# 金鱼缸靶场 × Wazuh 检测闭环实验报告

> 在 Kali 虚拟机上自建 PHP + SQLite 靶场「金鱼缸」，接入 Wazuh 完成日志采集、自定义规则编写和越权攻击验证，打通「攻击 → 日志 → 规则 → 告警」的完整检测链路。

---

## 1. 项目概述

- **目标**：在本地虚拟化环境里搭建一套属于自己的服务网页作为靶场，并把它接到 Wazuh 做安全监控；通过自己制造攻击，验证检测规则是否准确告警。
- **成果**：
  - 自建「金鱼缸」站点（注册/登录/待办/收藏/便签/管理员后台），刻意保留 3 类越权漏洞；
  - 打通 Apache 访问日志与应用审计日志 → Kali 上的 Wazuh agent → Wazuh manager → 看板；
  - 编写自定义 decoder 2 个、检测规则 4 条（登录失败 / 暴力破解 / 垂直越权 / 水平越权）；
  - 完成暴力破解、垂直越权、水平越权、自提权 4 类攻击验证，看板可见对应告警。

---

## 2. 环境与网络

| 角色 | 位置 | 地址 | 说明 |
|---|---|---|---|
| 宿主机 | Windows | 10.29.9.221 | 装 Wazuh agent（ID 001，`win-desktop`） |
| 靶场 + 日志采集 | VirtualBox · Kali Linux | 10.29.10.110/18 | Apache + PHP 8.4 + SQLite；Wazuh agent（ID 002，`kali-lab`） |
| 检测平台 | VirtualBox · Wazuh OVA 4.14.11 | 10.29.23.126/18 | Wazuh manager、indexer、dashboard（`https://10.29.23.126`） |
| 网关 / DNS | 校园网 | 10.29.0.1 / 120.196.165.24、211.136.192.6 | — |

两台虚机均为桥接模式、手动配置静态 IP：

- Kali：`NetworkManager`，连接名「有线连接 1」，`nmcli connection modify ... ipv4.method manual`
- Wazuh：`systemd-networkd`，`/etc/systemd/network/20-eth0.network` 写 `Address/Gateway/DNS`

---

## 3. 靶场「金鱼缸」设计

### 3.1 技术栈与部署

- 部署路径：`/var/www/html/`
- 文件：

| 文件 | 作用 |
|---|---|
| `db.php` | SQLite 初始化（`users` / `links` / `todos` / `notes`），预置管理员 `admin` |
| `index.php` | 登录注册 + 待办 / 收藏 / 便签三个标签页（PHP + HTML + CSS + JS 单文件） |
| `admin.php` | 用户管理：用户列表、改角色、删用户 |
| `goldfish.db` | SQLite 数据库 |

- Apache vhost：`/etc/apache2/sites-available/goldfish.conf`，`ServerName goldfish.cn`，本机 hosts 把 `goldfish.cn` 指到 `10.29.10.110`
- 访问地址：`http://goldfish.cn`（或 `http://10.29.10.110`）

### 3.2 故意保留的漏洞

| 编号 | 漏洞 | 位置 | 说明 |
|---|---|---|---|
| V1 | 水平越权（读） | `index.php` `?open=<id>` | 只按 `id` 查 `links`，不校验 `uid` |
| V2 | 水平越权（改/删） | `index.php` `edit_note` / `del_link` / `toggle_todo` / `del_todo` / `edit_note_body` / `del_note` | SQL 只按 `id` 执行，不校验归属 |
| V3 | 垂直越权 | `admin.php` | 只判断 `$_SESSION['uid']` 是否登录，不校验 `role`；普通用户直接访问并操作 |
| V4 | 自提权 | `admin.php` `act=role` | `role` 直接取 POST 参数，普通用户可把自己改成 `admin` |
| V5 | 弱口令 | 系统层 | Kali 默认 `kali/kali` 且密码可 sudo |

> ⚠️ 仅用于本机/内网学习，切勿暴露到公网。

---

## 4. 日志采集链路

```
Apache access.log ─┐
                   ├─→ Wazuh agent (Kali, 002) ─→ Wazuh manager (10.29.23.126:1514) ─→ 看板
goldfish_admin.log ┘
```

### 4.1 Apache 访问日志

原来 Debian 默认把 vhost 日志写到 `/var/log/apache2/other_vhosts_access.log`（格式 `vhost_combined`，带 `goldfish.cn:80` 前缀），而 agent 采集的是标准 `access.log`。在 vhost 里加一行覆盖：

```apache
<VirtualHost *:80>
    ServerName goldfish.cn
    DocumentRoot /var/www/html
    CustomLog ${APACHE_LOG_DIR}/access.log combined
    <Directory /var/www/html>
        Options FollowSymLinks
        AllowOverride None
        Require all granted
    </Directory>
</VirtualHost>
```

`sudo apache2ctl configtest && sudo systemctl reload apache2`，日志行首变为客户端 IP：

```
10.29.9.221 - - [26/Dec/2026:10:00:00 +0800] "GET / HTTP/1.1" 200 16422 "-" "Mozilla/5.0 ..."
```

### 4.2 应用审计日志

登录失败返回 HTTP 401，使 Apache 日志可识别：

```php
$msg = '用户名或密码错误';
http_response_code(401);
```

`admin.php` 每次进入时写审计日志（`/var/log/goldfish_admin.log`）：

```php
file_put_contents('/var/log/goldfish_admin.log',
    date('M d H:i:s') . ' goldfish admin: admin_access user=' . ($_SESSION['uname'] ?? '-')
    . ' role=' . ($_SESSION['role'] ?? 'unknown')
    . ' uid=' . (int)$_SESSION['uid']
    . ' ip=' . ($_SERVER['REMOTE_ADDR'] ?? '-') . "\n",
    FILE_APPEND);
```

`index.php` 中新增 `audit_idor()`：修改/删除操作前查目标记录真实归属，若 `owner uid ≠ 当前 uid` 则写一条 `goldfish idor: idor_detected ...` 到同一日志文件。

### 4.3 Kali 上的 Wazuh agent

`/var/ossec/etc/ossec.conf`：

```xml
<localfile>
  <log_format>syslog</log_format>
  <location>/var/log/goldfish_admin.log</location>
</localfile>
```

（该 agent 原本已配置采集 `/var/log/apache2/access.log`；manager 地址改为 `10.29.23.126` 后重启服务。）

---

## 5. 检测规则设计

### 5.1 自定义 decoder

`/var/ossec/etc/decoders/local_decoder.xml`：

```xml
<decoder name="goldfish-admin">
  <program_name>^admin$</program_name>
</decoder>
<decoder name="goldfish-idor">
  <program_name>^idor$</program_name>
</decoder>
```

### 5.2 自定义规则

`/var/ossec/etc/rules/local_rules.xml`：

```xml
<rule id="100100" level="5">
  <if_sid>31101</if_sid>
  <id>^401$</id>
  <description>金鱼缸：登录失败（HTTP 401）</description>
</rule>

<rule id="100101" level="10" frequency="5" timeframe="60">
  <if_matched_sid>100100</if_matched_sid>
  <same_source_ip />
  <description>金鱼缸：疑似暴力破解登录（60 秒内 5 次 401）</description>
</rule>

<rule id="100102" level="10">
  <decoded_as>goldfish-admin</decoded_as>
  <match>role=user</match>
  <description>金鱼缸：普通用户访问管理员后台（疑似垂直越权）</description>
</rule>

<rule id="100105" level="12">
  <decoded_as>goldfish-idor</decoded_as>
  <match>idor_detected</match>
  <description>金鱼缸：检测到水平越权操作（跨用户修改/删除数据）</description>
</rule>
```

| 规则 | 等级 | 类型 | 触发条件 | 关键字段 |
|---|---|---|---|---|
| 100100 | 5 | 单条告警 | Apache 解码出 401（父规则 31101） | `if_sid`、`id` |
| 100101 | 10 | 关联告警 | 60 秒内同一源 IP 命中 100100 达 5 次 | `frequency`、`timeframe`、`same_source_ip` |
| 100102 | 10 | 审计告警 | 自定义 decoder `goldfish-admin` 且日志含 `role=user` | `decoded_as`、`match` |
| 100105 | 12 | 审计告警 | 自定义 decoder `goldfish-idor` 且日志含 `idor_detected` | `decoded_as`、`match` |

字段说明：

- `decoded_as`：要求日志先被指定的自定义 decoder 解析（对应 `local_decoder.xml` 里的 `name`）
- `match`：对日志原文做正则匹配（一条规则里只放一个 `match`，实测放多个时匹配会失败）
- `if_sid` / `if_matched_sid`：父规则 / 关联告警基准规则
- `same_source_ip`：多次命中必须来自同一源 IP，这是识别「同一个人在撞库」的关键

---

## 6. 攻击模拟与验证

### 6.1 暴力破解 → 100100 / 100101

在 Kali 上 60 秒内连发 6 次错误密码：

```bash
for i in 1 2 3 4 5 6; do
  curl -s -o /dev/null -w "$i -> %{http_code}\n" \
    -X POST -d 'act=login&username=admin&password=wrong' http://127.0.0.1/
done
```

访问日志出现 6 条 `"POST / HTTP/1.1" 401`；看板出现 6 条 `100100`（level 5）+ 1 条 `100101`（level 10 疑似暴力破解登录）。

![暴力破解告警](images/alert-bruteforce-100101.png)

### 6.2 垂直越权 → 100102

用普通账号 `goldfish`（role=user）访问 `http://goldfish.cn/admin.php`（页面可正常打开——漏洞本身）。审计日志写入 `role=user`，看板出现 `100102`（level 10）。

![垂直越权告警](images/alert-vertical-100102.png)

### 6.3 水平越权（Burp 改 id）

1. 账号 `AAA`（uid=3）有 todo id=1；账号 `BBB`（uid=4）用自己的会话在 Burp Repeater 把请求体 `act=toggle_todo&tab=todo&id=<自己的>` 改成 `id=1` 发送 → 返回 302，`AAA` 的待办被勾选；
2. `BBB` 把 `act=edit_note_body` 的 `id` 改成 `AAA` 的便签 id=1 → 便签内容被改成 `已被BBB篡改`；
3. `BBB` 把 `act=del_link` 的 `id` 改成 `AAA` 的收藏 id → 收藏被删除。

![Burp 抓包](images/burp-repeater.png)

每步修改后 `audit_idor()` 检测到归属不符，向 `goldfish_admin.log` 写入：

```
Dec 26 14:00:00 goldfish idor: idor_detected user=BBB uid=4 action=toggle_todo target=todos:1 owner_uid=3 ip=10.29.23.40
```

配合规则 `100105`（level 12）可在看板看到水平越权告警（验证方式：`wazuh-logtest` 喂入样本行，或复现上面的改包请求）。

### 6.4 自提权

普通用户 `BBB` 直接访问 `admin.php`，在用户管理列表里把自己的角色改为 `admin` → 退出重登，顶栏出现「· 管理员」和「用户管理」入口。

---

## 7. 遇到的问题与解决

| 问题 | 原因 | 解决 |
|---|---|---|
| 站点访问日志进不了 Wazuh | Apache 实际写 `other_vhosts_access.log`，agent 采的是 `access.log` | vhost 加 `CustomLog .../access.log combined` 并 reload |
| 登录失败无法被日志识别 | 登录失败返回 HTTP 200 | PHP 中 `http_response_code(401)` |
| Wazuh 虚机地址变化导致 agent 全部断连 | 桥接网卡 DHCP 重新分配地址（10.29.10.113 → 10.29.23.126） | 两台虚机改静态 IP：Wazuh 改 systemd-networkd `.network` 文件，Kali 用 nmcli |
| 自定义日志 `No decoder matched` | syslog 预解析出 `program_name: admin` 但无对应 decoder | 新建 `local_decoder.xml` 定义 `goldfish-admin` / `goldfish-idor` |
| 自定义规则同时写两个 `<match>` 不命中 | 实测该写法没匹配上 | 改为单个 `match`（`role=user` / `idor_detected`）即可命中 |
| Wazuh 控制台无法粘贴 | VirtualBox 无图形界面、无共享粘贴板 | 宿主机 PowerShell `ssh wazuh-user@10.29.23.126` 登录后操作 |
| `wazuh-logtest` 交互式粘贴失败 | 空行导致退出或误输到 bash | 改用 `echo '...' \| sudo /var/ossec/bin/wazuh-logtest` 管道方式 |

---

## 8. 总结与改进

- **完成度**：四条规则均已在看板看到对应告警（100100/100101/100102 有截图，100105 经 logtest 验证）；弱口令、水平越权、垂直越权、自提权四类攻击均已实操复现。
- **局限**：
  - Apache access.log 不记录 POST 请求体，水平越权只能靠应用层审计日志发现；
  - 站点无 HTTPS，凭据明文传输；
  - SQLite 文件、Kali 弱口令 `kali/kali` 属于实验环境，不可用于生产；
  - 告警仅在看板展示，尚未做自动阻断/联动。
- **改进方向**：给越权操作补全审计字段（被操作对象内容摘要）、增加登录成功后的会话审计、把 Windows 日志也纳入关联分析、尝试告警触发主动响应脚本。

---

## 附：仓库文件

```
.
├── README.md            # 本报告
├── src/                 # 靶场源码（故意含漏洞，仅供实验）
│   ├── db.php
│   ├── index.php
│   └── admin.php
├── rules/local_rules.xml        # 自定义规则
├── decoders/local_decoder.xml   # 自定义 decoder
├── config/goldfish.conf         # Apache vhost
└── images/                      # 告警截图
```