<?php
require __DIR__ . '/db.php';
session_start();
$pdo = db();
$msg = '';
$tab = 'login';
$CATS = ['学习', '工具', '购物', '其他'];

function h($s) { return htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8'); }

function audit_idor(PDO $pdo, string $table, string $act): void {
    $id  = (int)($_POST['id'] ?? 0);
    $uid = (int)($_SESSION['uid'] ?? 0);
    if (!$id || !$uid) return;
    $st = $pdo->prepare("SELECT uid FROM {$table} WHERE id = ?");
    $st->execute([$id]);
    $owner = $st->fetchColumn();
    if ($owner !== false && (int)$owner !== $uid) {
        file_put_contents('/var/log/goldfish_admin.log',
            date('M d H:i:s') . ' goldfish idor: idor_detected'
            . ' user=' . ($_SESSION['uname'] ?? '-')
            . ' uid=' . $uid
            . ' action=' . $act
            . ' target=' . $table . ':' . $id
            . ' owner_uid=' . $owner
            . ' ip=' . ($_SERVER['REMOTE_ADDR'] ?? '-') . "\n",
            FILE_APPEND);
    }
}

$logged = !empty($_SESSION['uid']);
$view = $_GET['tab'] ?? 'todo';
if (!in_array($view, ['todo', 'links', 'notes'], true)) $view = 'todo';

// 越权点 1：打开收藏不校验归属
if (isset($_GET['open']) && $logged) {
    $st = $pdo->prepare('SELECT url FROM links WHERE id = ?');
    $st->execute([(int)$_GET['open']]);
    $row = $st->fetch(PDO::FETCH_ASSOC);
    if ($row) {
        header('Location: ' . $row['url']);
        exit;
    }
    header('Location: /');
    exit;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $act = $_POST['act'] ?? '';
    $back = '/?tab=' . preg_replace('/[^a-z]/', '', $_POST['tab'] ?? 'todo');

    if ($act === 'register') {
        $tab = 'register';
        $u = trim($_POST['username'] ?? '');
        $p = $_POST['password'] ?? '';
        if (strlen($u) < 3 || strlen($u) > 16) {
            $msg = '用户名需 3–16 位';
        } elseif (strlen($p) < 6) {
            $msg = '密码至少 6 位';
        } else {
            $st = $pdo->prepare('SELECT id FROM users WHERE username = ?');
            $st->execute([$u]);
            if ($st->fetch()) {
                $msg = '该用户名已被占用';
            } else {
                $pdo->prepare('INSERT INTO users(username, pass) VALUES(?, ?)')
                    ->execute([$u, password_hash($p, PASSWORD_DEFAULT)]);
                $_SESSION['uid']   = (int)$pdo->lastInsertId();
                $_SESSION['uname'] = $u;
                $_SESSION['role']  = 'user';
                header('Location: /');
                exit;
            }
        }
    }

    if ($act === 'login') {
        $u = trim($_POST['username'] ?? '');
        $p = $_POST['password'] ?? '';
        $st = $pdo->prepare('SELECT * FROM users WHERE username = ?');
        $st->execute([$u]);
        $row = $st->fetch(PDO::FETCH_ASSOC);
        if ($row && password_verify($p, $row['pass'])) {
            $_SESSION['uid']   = (int)$row['id'];
            $_SESSION['uname'] = $row['username'];
            $_SESSION['role']  = $row['role'];
            header('Location: /');
            exit;
        }
        $msg = '用户名或密码错误';
        http_response_code(401);
    }

    if ($act === 'logout') {
        session_destroy();
        header('Location: /');
        exit;
    }

    if ($act === 'add_link' && $logged) {
        $title = trim($_POST['title'] ?? '');
        $url   = trim($_POST['url'] ?? '');
        $note  = trim($_POST['note'] ?? '');
        $cat   = in_array($_POST['category'] ?? '', $CATS, true) ? $_POST['category'] : '其他';
        if (!preg_match('#^https?://#i', $url)) {
            $msg = '地址需以 http:// 或 https:// 开头';
        } else {
            if ($title === '') $title = parse_url($url, PHP_URL_HOST) ?: $url;
            $pdo->prepare('INSERT INTO links(uid, title, url, note, category) VALUES(?, ?, ?, ?, ?)')
                ->execute([$_SESSION['uid'], $title, $url, $note, $cat]);
            header('Location: ' . $back);
            exit;
        }
    }

    // 越权点 2：改收藏备注、删收藏，都只按 id
    if ($act === 'edit_note' && $logged) {
        audit_idor($pdo, 'links', 'edit_note');
        $note = trim($_POST['note'] ?? '');
        $pdo->prepare('UPDATE links SET note = ? WHERE id = ?')
            ->execute([$note, (int)($_POST['id'] ?? 0)]);
        header('Location: ' . $back);
        exit;
    }

    if ($act === 'del_link' && $logged) {
        audit_idor($pdo, 'links', 'del_link');
        $pdo->prepare('DELETE FROM links WHERE id = ?')
            ->execute([(int)($_POST['id'] ?? 0)]);
        header('Location: ' . $back);
        exit;
    }

    if ($act === 'add_todo' && $logged) {
        $text = trim($_POST['text'] ?? '');
        if ($text !== '') {
            $pdo->prepare('INSERT INTO todos(uid, text) VALUES(?, ?)')
                ->execute([$_SESSION['uid'], $text]);
        }
        header('Location: /?tab=todo');
        exit;
    }

    // 越权点 3：勾选、删待办只按 id
    if ($act === 'toggle_todo' && $logged) {
        audit_idor($pdo, 'todos', 'toggle_todo');
        $pdo->prepare('UPDATE todos SET done = 1 - done WHERE id = ?')
            ->execute([(int)($_POST['id'] ?? 0)]);
        header('Location: /?tab=todo');
        exit;
    }

    if ($act === 'del_todo' && $logged) {
        audit_idor($pdo, 'todos', 'del_todo');
        $pdo->prepare('DELETE FROM todos WHERE id = ?')
            ->execute([(int)($_POST['id'] ?? 0)]);
        header('Location: /?tab=todo');
        exit;
    }

    if ($act === 'add_note' && $logged) {
        $content = trim($_POST['content'] ?? '');
        if ($content !== '') {
            $pdo->prepare('INSERT INTO notes(uid, content) VALUES(?, ?)')
                ->execute([$_SESSION['uid'], $content]);
        }
        header('Location: /?tab=notes');
        exit;
    }

    // 越权点 4：改便签、删便签只按 id
    if ($act === 'edit_note_body' && $logged) {
        audit_idor($pdo, 'notes', 'edit_note_body');
        $content = trim($_POST['content'] ?? '');
        $pdo->prepare('UPDATE notes SET content = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?')
            ->execute([$content, (int)($_POST['id'] ?? 0)]);
        header('Location: /?tab=notes');
        exit;
    }

    if ($act === 'del_note' && $logged) {
        audit_idor($pdo, 'notes', 'del_note');
        $pdo->prepare('DELETE FROM notes WHERE id = ?')
            ->execute([(int)($_POST['id'] ?? 0)]);
        header('Location: /?tab=notes');
        exit;
    }
}

$todos = [];
$pending = 0;
$links = [];
$notes = [];
if ($logged) {
    $st = $pdo->prepare('SELECT * FROM todos WHERE uid = ? ORDER BY done ASC, id DESC');
    $st->execute([$_SESSION['uid']]);
    $todos = $st->fetchAll(PDO::FETCH_ASSOC);
    foreach ($todos as $t) if (!$t['done']) $pending++;

    $cat = $_GET['cat'] ?? '';
    if ($cat !== '' && in_array($cat, $CATS, true)) {
        $st = $pdo->prepare('SELECT * FROM links WHERE uid = ? AND category = ? ORDER BY id DESC');
        $st->execute([$_SESSION['uid'], $cat]);
    } else {
        $cat = '';
        $st = $pdo->prepare('SELECT * FROM links WHERE uid = ? ORDER BY id DESC');
        $st->execute([$_SESSION['uid']]);
    }
    $links = $st->fetchAll(PDO::FETCH_ASSOC);

    $st = $pdo->prepare('SELECT * FROM notes WHERE uid = ? ORDER BY id DESC');
    $st->execute([$_SESSION['uid']]);
    $notes = $st->fetchAll(PDO::FETCH_ASSOC);
}
?>
<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>金鱼缸</title>
<style>
  :root{
    --bg:#060e14;--panel:#0c1822;--panel2:#0a131c;--line:#17303f;
    --text:#d3e6f0;--dim:#7593a5;--fish:#ff8a3d;--aqua:#22d3a6;--err:#ef4444;
  }
  *{box-sizing:border-box;margin:0;padding:0}
  body{
    background:
      radial-gradient(900px 500px at 12% -8%,#0d2536 0,transparent 60%),
      radial-gradient(700px 400px at 88% 108%,#0a2230 0,transparent 60%),
      var(--bg);
    color:var(--text);font-family:-apple-system,"Segoe UI","Microsoft YaHei",sans-serif;
    min-height:100vh;
  }
  input[type=text],input[type=password],input[type=search],textarea,select{
    width:100%;background:var(--panel2);border:1px solid var(--line);border-radius:10px;
    padding:11px 13px;color:var(--text);font-size:14px;outline:none;font-family:inherit;
  }
  textarea{resize:vertical;min-height:64px;font-size:13px;line-height:1.6}
  input:focus,textarea:focus,select:focus{border-color:var(--aqua)}
  .btn{
    border:none;border-radius:11px;padding:12px 18px;font-size:14px;font-weight:600;
    color:#0a1218;cursor:pointer;font-family:inherit;white-space:nowrap;
    background:linear-gradient(135deg,var(--fish),#ffb16b);transition:.2s;
  }
  .btn:hover{filter:brightness(1.08)}
  .msg{font-size:12.5px;color:var(--err);background:#2a1214;border:1px solid #4a1e22;
       border-radius:8px;padding:9px 12px;margin-bottom:14px}

  /* 登录页 */
  .gate{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px}
  .card{
    width:100%;max-width:390px;background:rgba(12,24,34,.86);
    border:1px solid var(--line);border-radius:18px;padding:28px 26px 24px;backdrop-filter:blur(8px);
  }
  .brand{text-align:center;margin-bottom:22px}
  .fish{font-size:40px;display:block;margin-bottom:10px;animation:swim 3.2s ease-in-out infinite}
  @keyframes swim{0%,100%{transform:translateX(-6px) rotate(-3deg)}50%{transform:translateX(6px) rotate(3deg)}}
  .brand h1{font-size:23px;letter-spacing:3px;font-weight:700}
  .brand p{font-size:12px;color:var(--dim);margin-top:6px;letter-spacing:1px}
  .tabs{display:flex;border-bottom:1px solid var(--line);margin-bottom:20px}
  .tab{flex:1;text-align:center;padding:10px;font-size:14px;color:var(--dim);cursor:pointer;transition:.2s}
  .tab.on{color:var(--fish);border-bottom:2px solid var(--fish)}
  .fg{margin-bottom:14px}
  .fg label{display:block;font-size:12px;color:var(--dim);margin-bottom:6px}
  .card .btn{width:100%}

  /* 工作台 */
  .wrap{max-width:1080px;margin:0 auto;padding:0 20px 60px}
  .top{height:62px;display:flex;align-items:center;gap:12px;border-bottom:1px solid var(--line);margin-bottom:22px}
  .logo{font-size:20px}
  .top .ttl{font-size:16px;font-weight:600;letter-spacing:2px;color:var(--fish)}
  .nav{display:flex;gap:4px;margin-left:14px}
  .nav a{color:var(--dim);text-decoration:none;font-size:13.5px;padding:7px 14px;border-radius:9px;transition:.15s}
  .nav a:hover{color:var(--text)}
  .nav a.on{background:#102a24;color:var(--aqua)}
  .sp{flex:1}
  .who{font-size:12.5px;color:var(--dim);white-space:nowrap}
  .mini{
    background:transparent;border:1px solid var(--line);color:var(--dim);
    border-radius:8px;padding:6px 11px;font-size:12px;cursor:pointer;font-family:inherit;
    text-decoration:none;display:inline-block;
  }
  .mini:hover{color:var(--text);border-color:var(--aqua)}

  .stats{font-size:12.5px;color:var(--dim);margin-bottom:14px}
  .stats b{color:var(--fish);font-weight:600}

  /* 待办 */
  .bar{display:flex;gap:10px;margin-bottom:16px}
  .tlist{display:flex;flex-direction:column;gap:8px}
  .titem{
    display:flex;align-items:center;gap:12px;background:var(--panel);
    border:1px solid var(--line);border-radius:12px;padding:12px 14px;
  }
  .titem form{display:inline-flex}
  .chk{
    width:22px;height:22px;border-radius:6px;border:1px solid #2b4c5f;background:var(--panel2);
    color:#0a1218;font-size:13px;font-weight:700;cursor:pointer;display:flex;align-items:center;justify-content:center;
  }
  .titem.done .chk{background:var(--aqua);border-color:var(--aqua)}
  .titem .tx{flex:1;font-size:13.5px;line-height:1.5;word-break:break-word}
  .titem.done .tx{text-decoration:line-through;color:#4d6577}
  .x{background:none;border:none;color:#4d6577;cursor:pointer;font-size:12px;padding:2px 4px;font-family:inherit}
  .x:hover{color:var(--err)}

  /* 收藏 */
  .addbox{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:16px;margin-bottom:18px}
  .addbox .tt{font-size:12.5px;color:var(--dim);margin-bottom:12px;letter-spacing:1px}
  .addrow{display:grid;grid-template-columns:1.1fr 1.6fr 2fr .8fr auto;gap:10px}
  .addrow input,.addrow select{font-size:12.5px;padding:9px 11px}
  .addrow .btn{padding:0 18px;font-size:13px}
  .cats{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px}
  .cats a{font-size:12px;color:var(--dim);text-decoration:none;border:1px solid var(--line);border-radius:20px;padding:5px 12px}
  .cats a:hover{color:var(--text)}
  .cats a.on{color:var(--aqua);border-color:var(--aqua);background:#102a24}
  .grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(268px,1fr));gap:14px}
  .item{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:14px;display:flex;flex-direction:column;gap:10px;transition:.15s}
  .item:hover{border-color:#25536b;transform:translateY(-2px)}
  .ihead{display:flex;align-items:center;gap:10px}
  .ico{
    width:34px;height:34px;border-radius:9px;flex:none;position:relative;overflow:hidden;
    background:#10263a;display:flex;align-items:center;justify-content:center;
    font-size:15px;font-weight:700;color:var(--aqua);
  }
  .ico img{position:absolute;inset:0;width:100%;height:100%;object-fit:cover;background:#fff}
  .ihead .info{flex:1;min-width:0}
  .ihead .n{font-size:14px;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;color:var(--text);text-decoration:none;display:block}
  .ihead .n:hover{color:var(--fish)}
  .ihead .d{font-size:11.5px;color:var(--dim);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;margin-top:2px}
  .badge{font-size:10.5px;color:var(--fish);border:1px solid #4a3512;background:#1a1207;border-radius:20px;padding:2px 8px;flex:none}
  .note{
    font-size:12.5px;line-height:1.65;color:#a8c2d0;white-space:pre-wrap;word-break:break-word;
    background:var(--panel2);border:1px solid #122633;border-radius:9px;padding:9px 10px;min-height:44px;
  }
  .note.empty-note{color:#3f5666}
  .iFoot{display:flex;align-items:center;gap:10px;font-size:11.5px;color:#5c7a8c;margin-top:auto}
  .iFoot .sp{flex:1}
  .iFoot form{display:inline}
  details.edit{font-size:11.5px;color:#5c7a8c}
  details.edit summary{cursor:pointer;list-style:none;color:#5c7a8c;display:inline}
  details.edit summary:hover{color:var(--aqua)}
  details.edit summary::-webkit-details-marker{display:none}
  details.edit form{margin-top:8px;display:flex;flex-direction:column;gap:7px}
  details.edit .btn{padding:8px;font-size:12px}

  /* 便签 */
  .ngrid{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:14px}
  .stick{
    background:#1a2a1f;border:1px solid #2c4433;border-radius:4px 4px 14px 4px;
    padding:14px;display:flex;flex-direction:column;gap:10px;min-height:150px;
    box-shadow:0 6px 14px rgba(0,0,0,.25);
  }
  .stick .body{font-size:13px;line-height:1.7;color:#d3e6d8;white-space:pre-wrap;word-break:break-word;flex:1}
  .stick .foot{display:flex;align-items:center;gap:8px;font-size:11px;color:#5c7a6a}
  .stick .foot .sp{flex:1}
  .stick details summary{color:#7a9a86;cursor:pointer;list-style:none;display:inline}
  .stick details summary::-webkit-details-marker{display:none}
  .stick details form{margin-top:8px;display:flex;flex-direction:column;gap:7px}
  .stick details .btn{padding:7px;font-size:12px}

  .empty{padding:62px 0;display:flex;flex-direction:column;align-items:center;gap:12px}
  .empty .big{font-size:48px;opacity:.55;animation:swim 4s ease-in-out infinite}
  .empty h3{font-size:15px;font-weight:500;color:var(--dim)}
  .empty p{font-size:12.5px;color:#4d6577;text-align:center;line-height:1.8}

  @media (max-width:820px){
    .addrow{grid-template-columns:1fr}
    .addrow .btn{padding:11px}
    .top{flex-wrap:wrap;height:auto;padding:12px 0}
    .nav{margin-left:0}
  }
</style>
</head>
<body>

<?php if (!$logged): ?>
<div class="gate">
  <div class="card">
    <div class="brand">
      <span class="fish">🐠</span>
      <h1>金 鱼 缸</h1>
      <p>GOLDFISH · 每天打开的小面板</p>
    </div>

    <?php if ($msg): ?><div class="msg"><?= h($msg) ?></div><?php endif; ?>

    <div class="tabs">
      <div class="tab <?= $tab === 'login' ? 'on' : '' ?>" data-t="login">登录</div>
      <div class="tab <?= $tab === 'register' ? 'on' : '' ?>" data-t="register">注册</div>
    </div>

    <form method="post" id="fLogin" style="<?= $tab === 'login' ? '' : 'display:none' ?>">
      <input type="hidden" name="act" value="login">
      <div class="fg"><label>用户名</label>
        <input type="text" name="username" placeholder="输入用户名" autocomplete="off" required></div>
      <div class="fg"><label>密码</label>
        <input type="password" name="password" placeholder="输入密码" required></div>
      <button class="btn">进入鱼缸</button>
    </form>

    <form method="post" id="fReg" style="<?= $tab === 'register' ? '' : 'display:none' ?>">
      <input type="hidden" name="act" value="register">
      <div class="fg"><label>用户名</label>
        <input type="text" name="username" placeholder="3–16 位" autocomplete="off" required></div>
      <div class="fg"><label>密码</label>
        <input type="password" name="password" placeholder="至少 6 位" required></div>
      <button class="btn">创建鱼缸</button>
    </form>
  </div>
</div>

<?php else: ?>
<div class="wrap">
  <div class="top">
    <span class="logo">🐠</span>
    <span class="ttl">金鱼缸</span>
    <nav class="nav">
      <a href="/?tab=todo"  class="<?= $view === 'todo'  ? 'on' : '' ?>">待办</a>
      <a href="/?tab=links" class="<?= $view === 'links' ? 'on' : '' ?>">收藏</a>
      <a href="/?tab=notes" class="<?= $view === 'notes' ? 'on' : '' ?>">便签</a>
    </nav>
    <span class="sp"></span>
    <span class="who"><?= h($_SESSION['uname']) ?><?= ($_SESSION['role'] ?? '') === 'admin' ? ' · 管理员' : '' ?></span>
    <?php if (($_SESSION['role'] ?? '') === 'admin'): ?>
      <a class="mini" href="/admin.php">用户管理</a>
    <?php endif; ?>
    <form method="post" style="display:inline">
      <input type="hidden" name="act" value="logout">
      <button class="mini">退出</button>
    </form>
  </div>

  <?php if ($msg): ?><div class="msg"><?= h($msg) ?></div><?php endif; ?>

  <?php if ($view === 'todo'): ?>
    <form method="post" class="bar">
      <input type="hidden" name="act" value="add_todo">
      <input type="hidden" name="tab" value="todo">
      <input type="text" name="text" placeholder="今天要做什么？回车添加" required autofocus>
      <button class="btn">添加</button>
    </form>
    <div class="stats">还有 <b><?= $pending ?></b> 条没做</div>
    <?php if (!$todos): ?>
      <div class="empty"><div class="big">📝</div><h3>待办是空的</h3><p>上面输入一条，今天就有着落了。</p></div>
    <?php else: ?>
      <div class="tlist">
        <?php foreach ($todos as $t): ?>
          <div class="titem <?= $t['done'] ? 'done' : '' ?>">
            <form method="post">
              <input type="hidden" name="act" value="toggle_todo">
              <input type="hidden" name="tab" value="todo">
              <input type="hidden" name="id" value="<?= $t['id'] ?>">
              <button class="chk" title="完成/取消"><?= $t['done'] ? '✓' : '' ?></button>
            </form>
            <span class="tx"><?= h($t['text']) ?></span>
            <form method="post" onsubmit="return confirm('删除这条待办？')">
              <input type="hidden" name="act" value="del_todo">
              <input type="hidden" name="tab" value="todo">
              <input type="hidden" name="id" value="<?= $t['id'] ?>">
              <button class="x">删除</button>
            </form>
          </div>
        <?php endforeach; ?>
      </div>
    <?php endif; ?>
  <?php endif; ?>

  <?php if ($view === 'links'): ?>
    <div class="addbox">
      <div class="tt">收藏一个网址</div>
      <form method="post" class="addrow">
        <input type="hidden" name="act" value="add_link">
        <input type="hidden" name="tab" value="links">
        <input type="text" name="title" placeholder="名称（可留空）">
        <input type="text" name="url" placeholder="https://example.com" required>
        <input type="text" name="note" placeholder="备注：账号密码、用途…">
        <select name="category">
          <?php foreach ($CATS as $c): ?><option value="<?= $c ?>"><?= $c ?></option><?php endforeach; ?>
        </select>
        <button class="btn">收进鱼缸</button>
      </form>
    </div>

    <div class="cats">
      <a href="/?tab=links" class="<?= $cat === '' ? 'on' : '' ?>">全部</a>
      <?php foreach ($CATS as $c): ?>
        <a href="/?tab=links&cat=<?= urlencode($c) ?>" class="<?= $cat === $c ? 'on' : '' ?>"><?= $c ?></a>
      <?php endforeach; ?>
    </div>

    <?php if (!$links): ?>
      <div class="empty"><div class="big">🐠</div><h3>还没有收藏</h3><p>上面填一个网址，收进鱼缸。</p></div>
    <?php else: ?>
      <div class="grid">
        <?php foreach ($links as $l):
          $host = parse_url($l['url'], PHP_URL_HOST) ?: $l['url'];
          $letter = strtoupper(mb_substr($l['title'] !== '' ? $l['title'] : $host, 0, 1));
        ?>
        <div class="item">
          <div class="ihead">
            <div class="ico">
              <span><?= h($letter) ?></span>
              <img src="https://<?= h($host) ?>/favicon.ico" alt="" loading="lazy" onerror="this.remove()">
            </div>
            <div class="info">
              <a class="n" href="/?open=<?= $l['id'] ?>" target="_blank" rel="noopener noreferrer"
                 title="<?= h($l['title']) ?>"><?= h($l['title']) ?></a>
              <div class="d"><?= h($host) ?></div>
            </div>
            <span class="badge"><?= h($l['category']) ?></span>
          </div>

          <div class="note <?= $l['note'] === '' ? 'empty-note' : '' ?>"><?= $l['note'] === '' ? '暂无备注' : h($l['note']) ?></div>

          <div class="iFoot">
            <span class="sp"></span>
            <details class="edit">
              <summary>备注</summary>
              <form method="post">
                <input type="hidden" name="act" value="edit_note">
                <input type="hidden" name="tab" value="links">
                <input type="hidden" name="id" value="<?= $l['id'] ?>">
                <textarea name="note" placeholder="写点备注…"><?= h($l['note']) ?></textarea>
                <button class="btn">保存备注</button>
              </form>
            </details>
            <form method="post" onsubmit="return confirm('确定移除这条收藏？')">
              <input type="hidden" name="act" value="del_link">
              <input type="hidden" name="tab" value="links">
              <input type="hidden" name="id" value="<?= $l['id'] ?>">
              <button class="x">删除</button>
            </form>
          </div>
        </div>
        <?php endforeach; ?>
      </div>
    <?php endif; ?>
  <?php endif; ?>

  <?php if ($view === 'notes'): ?>
    <form method="post" class="bar">
      <input type="hidden" name="act" value="add_note">
      <input type="hidden" name="tab" value="notes">
      <input type="text" name="content" placeholder="记一条便签：快递单号、截止日期、随便什么都行…" required autofocus>
      <button class="btn">贴上去</button>
    </form>

    <?php if (!$notes): ?>
      <div class="empty"><div class="big">🗒️</div><h3>便签墙是空的</h3><p>随手记的东西都贴这儿。</p></div>
    <?php else: ?>
      <div class="ngrid">
        <?php foreach ($notes as $n): ?>
          <div class="stick">
            <div class="body"><?= h($n['content']) ?></div>
            <div class="foot">
              <span><?= h(substr($n['updated_at'], 0, 16)) ?></span>
              <span class="sp"></span>
              <details>
                <summary>改</summary>
                <form method="post">
                  <input type="hidden" name="act" value="edit_note_body">
                  <input type="hidden" name="tab" value="notes">
                  <input type="hidden" name="id" value="<?= $n['id'] ?>">
                  <textarea name="content" required><?= h($n['content']) ?></textarea>
                  <button class="btn">保存</button>
                </form>
              </details>
              <form method="post" onsubmit="return confirm('删掉这张便签？')">
                <input type="hidden" name="act" value="del_note">
                <input type="hidden" name="tab" value="notes">
                <input type="hidden" name="id" value="<?= $n['id'] ?>">
                <button class="x">删</button>
              </form>
            </div>
          </div>
        <?php endforeach; ?>
      </div>
    <?php endif; ?>
  <?php endif; ?>
</div>
<?php endif; ?>

<script>
  document.querySelectorAll('.tab').forEach(t => {
    t.onclick = () => {
      document.querySelectorAll('.tab').forEach(x => x.classList.remove('on'));
      t.classList.add('on');
      const isLogin = t.dataset.t === 'login';
      document.getElementById('fLogin').style.display = isLogin ? '' : 'none';
      document.getElementById('fReg').style.display   = isLogin ? 'none' : '';
    };
  });
</script>
</body>
</html>
