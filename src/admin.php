<?php
require __DIR__ . '/db.php';
session_start();

// 漏洞点：只判断是否登录，不校验 role —— 普通用户直接访问也能进
if (empty($_SESSION['uid'])) {
    header('Location: /');
    exit;
}

$pdo = db();

file_put_contents('/var/log/goldfish_admin.log',
    date('M d H:i:s') . ' goldfish admin: admin_access user=' . ($_SESSION['uname'] ?? '-')
    . ' role=' . ($_SESSION['role'] ?? 'unknown')
    . ' uid=' . (int)$_SESSION['uid']
    . ' ip=' . ($_SERVER['REMOTE_ADDR'] ?? '-') . "\n",
    FILE_APPEND);

function h($s) { return htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8'); }

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $act = $_POST['act'] ?? '';

    if ($act === 'role') {
        // 漏洞点：role 直接取表单值，普通用户也能把自己改成 admin
        $pdo->prepare('UPDATE users SET role = ? WHERE id = ?')
            ->execute([$_POST['role'] ?? 'user', (int)($_POST['id'] ?? 0)]);
        header('Location: /admin.php');
        exit;
    }

    if ($act === 'deluser') {
        $id = (int)($_POST['id'] ?? 0);
        $pdo->prepare('DELETE FROM links WHERE uid = ?')->execute([$id]);
        $pdo->prepare('DELETE FROM users WHERE id = ?')->execute([$id]);
        header('Location: /admin.php');
        exit;
    }
}

$users = $pdo->query("SELECT u.*, (SELECT COUNT(*) FROM links WHERE uid = u.id) AS cnt
                      FROM users u ORDER BY u.id")->fetchAll(PDO::FETCH_ASSOC);
?>
<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>用户管理 - 金鱼缸</title>
<style>
  *{box-sizing:border-box;margin:0;padding:0}
  body{background:#060e14;color:#d3e6f0;font-family:-apple-system,"Segoe UI","Microsoft YaHei",sans-serif;padding:24px}
  .wrap{max-width:960px;margin:0 auto}
  .top{display:flex;align-items:center;gap:12px;margin-bottom:18px}
  .ttl{color:#ff8a3d;font-weight:600;letter-spacing:2px;font-size:16px}
  .sp{flex:1}
  a.mini{background:transparent;border:1px solid #17303f;color:#7593a5;border-radius:8px;padding:6px 11px;font-size:12px;text-decoration:none}
  a.mini:hover{color:#d3e6f0;border-color:#22d3a6}
  table{width:100%;border-collapse:collapse;background:#0c1822;border:1px solid #17303f;border-radius:12px;overflow:hidden}
  th,td{padding:10px 12px;text-align:left;font-size:13px;border-bottom:1px solid #17303f}
  th{color:#7593a5;font-weight:500;font-size:12px}
  .role-admin{color:#ff8a3d;font-weight:600}
  select{background:#0a131c;color:#d3e6f0;border:1px solid #17303f;border-radius:7px;padding:5px 7px;font-size:12px}
  button{background:none;border:1px solid #17303f;color:#7593a5;border-radius:7px;padding:5px 9px;font-size:12px;cursor:pointer;font-family:inherit}
  button:hover{color:#d3e6f0;border-color:#22d3a6}
  button.del:hover{color:#ef4444;border-color:#ef4444}
  form{display:inline}
</style>
</head>
<body>
<div class="wrap">
  <div class="top">
    <span class="ttl">🐠 用户管理</span>
    <span class="sp"></span>
    <a class="mini" href="/">← 回鱼缸</a>
  </div>
  <table>
    <tr><th>ID</th><th>用户名</th><th>角色</th><th>收藏数</th><th>注册时间</th><th>操作</th></tr>
    <?php foreach ($users as $u): ?>
    <tr>
      <td><?= $u['id'] ?></td>
      <td><?= h($u['username']) ?></td>
      <td class="<?= $u['role'] === 'admin' ? 'role-admin' : '' ?>"><?= h($u['role']) ?></td>
      <td><?= $u['cnt'] ?></td>
      <td><?= h($u['created_at']) ?></td>
      <td>
        <form method="post">
          <input type="hidden" name="act" value="role">
          <input type="hidden" name="id" value="<?= $u['id'] ?>">
          <select name="role">
            <option value="user"  <?= $u['role'] === 'user'  ? 'selected' : '' ?>>user</option>
            <option value="admin" <?= $u['role'] === 'admin' ? 'selected' : '' ?>>admin</option>
          </select>
          <button>改角色</button>
        </form>
        <form method="post" onsubmit="return confirm('删除该用户及其收藏？')">
          <input type="hidden" name="act" value="deluser">
          <input type="hidden" name="id" value="<?= $u['id'] ?>">
          <button class="del">删除</button>
        </form>
      </td>
    </tr>
    <?php endforeach; ?>
  </table>
</div>
</body>
</html>
