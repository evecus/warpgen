/// 网页面板 HTML。
/// 由原 index.html 转为 Rust 字符串常量，去掉 include_str! 编译时内嵌外部文件。
#[allow(dead_code)]
pub const INDEX_HTML: &str = r##"<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>warpgen 面板</title>
  <style>
    :root {
      font-family: system-ui, -apple-system, "Segoe UI", sans-serif;
      color: #1f2328;
      background: #f6f8fa;
    }
    body { margin: 0; padding: 24px; }
    h1 { font-size: 20px; margin: 0 0 16px; }
    h2 { font-size: 16px; margin: 0 0 12px; }
    .card {
      background: #fff;
      border: 1px solid #d0d7de;
      border-radius: 8px;
      padding: 16px;
      margin-bottom: 16px;
      max-width: 960px;
    }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 16px; }
    label { display: block; font-size: 13px; margin-bottom: 4px; }
    input, textarea, select {
      width: 100%;
      box-sizing: border-box;
      padding: 8px;
      border: 1px solid #d0d7de;
      border-radius: 6px;
      font: inherit;
      margin-bottom: 10px;
    }
    textarea { min-height: 72px; resize: vertical; }
    button {
      padding: 7px 14px;
      border: 1px solid #0969da;
      border-radius: 6px;
      background: #0969da;
      color: #fff;
      cursor: pointer;
      font: inherit;
      margin-right: 8px;
    }
    button.secondary { background: #fff; color: #24292f; border-color: #d0d7de; }
    button:disabled { opacity: .55; cursor: not-allowed; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid #d8dee4; }
    th { color: #57606a; font-weight: 600; }
    pre {
      background: #f6f8fa;
      border: 1px solid #d8dee4;
      border-radius: 6px;
      padding: 10px;
      max-height: 260px;
      overflow: auto;
      font-size: 12px;
    }
    .muted { color: #57606a; font-size: 13px; }
    .error { color: #cf222e; }
    .ok { color: #1a7f37; }
    #loginCard { max-width: 380px; }
    /* 页签 */
    .tabs { display: flex; gap: 4px; border-bottom: 2px solid #d0d7de; margin-bottom: 16px; max-width: 960px; }
    .tabs button {
      background: transparent; color: #57606a; border: none;
      border-bottom: 2px solid transparent; border-radius: 0;
      margin-bottom: -2px; padding: 8px 16px; font-size: 14px;
    }
    .tabs button.active { color: #0969da; border-bottom-color: #0969da; font-weight: 600; }
    .page { display: none; }
    .page.active { display: block; }
    /* 运行页：状态大图标 */
    .state-icons { display: flex; gap: 24px; margin: 8px 0 20px; }
    .state-icon {
      flex: 1; max-width: 220px; text-align: center; padding: 20px 12px;
      border: 2px solid #d0d7de; border-radius: 12px; opacity: .35; filter: grayscale(1);
      transition: opacity .2s, filter .2s, border-color .2s;
    }
    .state-icon svg { width: 96px; height: 96px; display: block; margin: 0 auto 8px; }
    .state-icon .label { font-size: 16px; font-weight: 600; }
    .state-icon.active { opacity: 1; filter: none; }
    .state-icon.running.active { border-color: #1a7f37; color: #1a7f37; }
    .state-icon.stopped.active { border-color: #cf222e; color: #cf222e; }
    .hint { font-size: 12px; color: #77839a; margin: -6px 0 10px; }
    .switch-row { display: flex; align-items: center; gap: 8px; margin-bottom: 10px; font-size: 13px; }
    .switch-row input { width: auto; margin: 0; }
  </style>
</head>
<body>
  <h1>warpgen 面板</h1>

  <div class="card" id="loginCard">
    <h2>登录</h2>
    <form id="loginForm">
      <label>用户名</label>
      <input id="username" autocomplete="username" value="admin">
      <label>密码</label>
      <input id="password" type="password" autocomplete="current-password">
      <button type="submit">登录</button>
    </form>
    <div id="loginMsg" class="muted"></div>
  </div>

  <div id="app" style="display:none">
    <div class="tabs">
      <button id="tab-run" class="active" onclick="showPage('run')">运行</button>
      <button id="tab-route" onclick="showPage('route')">路由配置</button>
      <button id="tab-warp" onclick="showPage('warp')">WARP 配置</button>
      <button id="tab-proxy" onclick="showPage('proxy')">代理配置</button>
    </div>

    <!-- ── 路由配置（代理客户端功能）────────────────────────────────── -->
    <!-- ── 运行 ────────────────────────────────────────────────────── -->
    <div class="page active" id="page-run">
      <div class="card">
        <h2>运行状态</h2>
        <div class="state-icons">
          <div id="iconRunning" class="state-icon running">
            <svg viewBox="0 0 96 96" fill="none" stroke="currentColor" stroke-width="6" stroke-linecap="round" stroke-linejoin="round">
              <circle cx="48" cy="48" r="40"/>
              <path d="M28 49l14 14 27-30"/>
            </svg>
            <div class="label">运行中</div>
          </div>
          <div id="iconStopped" class="state-icon stopped active">
            <svg viewBox="0 0 96 96" fill="none" stroke="currentColor" stroke-width="6" stroke-linecap="round" stroke-linejoin="round">
              <circle cx="48" cy="48" r="40"/>
              <rect x="34" y="34" width="28" height="28" rx="3" fill="currentColor"/>
            </svg>
            <div class="label">已停止</div>
          </div>
        </div>
        <div id="tunnelStatus" class="muted">未运行</div>
        <div style="margin-top:12px">
          <button id="tunnelStartBtn">启动</button>
          <button id="tunnelStopBtn" class="secondary">停止</button>
        </div>
        <div id="tunnelMsg" class="muted"></div>
      </div>
    </div>

    <div class="page" id="page-route">
      <div class="card">
        <h2>代理客户端</h2>
        <div class="grid">
          <div>
            <label>mixed 监听（HTTP+SOCKS）</label>
            <input id="tunnelMixed" placeholder="127.0.0.1:2080">
          </div>
          <div>
            <label>tproxy 监听（Linux，可选）</label>
            <input id="tunnelTproxy" placeholder="留空则不启用，如 0.0.0.0:7878">
          </div>
          <div>
            <label>默认出站</label>
            <select id="tunnelOutbound">
              <option value="warp">warp（WARP 隧道）</option>
              <option value="direct">direct（直连）</option>
              <option value="block">block（拒绝）</option>
            </select>
          </div>
          <div>
            <label>协议嗅探</label>
            <select id="tunnelSniff">
              <option value="true">开启（TLS / HTTP / QUIC SNI）</option>
              <option value="false">关闭</option>
            </select>
          </div>
          <div>
            <label>直连 DNS 上游（逗号分隔，可选）：direct 出站的域名用它解析</label>
            <input id="tunnelDnsDirect" placeholder="223.5.5.5,119.29.29.29">
          </div>
          <div>
            <label>代理 DNS 上游（逗号分隔，可选）：warp 出站的域名用它解析，查询经 WARP 隧道发出</label>
            <input id="tunnelDnsWarp" placeholder="1.1.1.1,8.8.8.8">
          </div>
          <div>
            <label>DNS 劫持监听（UDP，可选）：按路由规则选上游，block 域名返回空响应</label>
            <input id="tunnelDnsHijack" placeholder="留空则不启用，如 0.0.0.0:5353">
          </div>
        </div>

        <h2 style="margin-top:8px">Fake-IP</h2>
        <div class="hint">启用后，走 warp 代理出站的域名在 DNS 劫持里返回 Fake-IP 假地址；系统流量到达 tproxy 后按假地址反查域名、强制走 warp 出站，真实解析只发生在 WARP 隧道内。需要同时配置 DNS 劫持监听。</div>
        <div class="switch-row">
          <input id="tunnelFakeipEnabled" type="checkbox">
          <span>启用 Fake-IP</span>
        </div>
        <div class="grid">
          <div>
            <label>Fake-IP v4 网段（CIDR）</label>
            <input id="tunnelFakeipV4" placeholder="198.18.0.0/15">
          </div>
          <div>
            <label>Fake-IP v6 网段（CIDR，可选）</label>
            <input id="tunnelFakeipV6" placeholder="fc00::/18">
          </div>
        </div>

        <label>分流规则（每行一条：DOMAIN-SUFFIX,cn,direct / IP-CIDR,10.0.0.0/8,direct / MATCH,warp / RULE-SET,/path/rules.frs,direct）</label>
        <textarea id="tunnelRules" style="min-height:96px;font-family:monospace"></textarea>
        <div style="margin-top:8px">
          <button id="saveSettingsBtn">保存设置</button>
        </div>
        <div id="settingsMsg" class="muted"></div>
      </div>
    </div>

    <!-- ── WARP 配置 ───────────────────────────────────────────────── -->
    <div class="page" id="page-warp">
      <div class="grid">
        <div class="card">
          <h2>生成配置</h2>
          <div id="configInfo" class="muted">暂无配置</div>
          <button id="genBtn">生成 WARP 配置</button>
          <button id="delBtn" class="secondary" disabled>删除配置</button>
          <button id="scanBtn" class="secondary">扫描端点</button>
          <div id="actionMsg" class="muted"></div>
        </div>

        <div class="card">
          <h2>注册与扫描设置</h2>
          <label>注册代理（可选，例如 http://127.0.0.1:7890）</label>
          <input id="proxy">
          <label>API 主机（每行一个）</label>
          <textarea id="apiHosts"></textarea>
          <label>常用扫描端口（逗号分隔）</label>
          <input id="scanPorts">
          <label>并发数</label>
          <input id="concurrency" type="number" min="1" max="512">
          <label>TLS 分片（仅直连出站；把首个 ClientHello 切成多段发送，用于对抗 SNI 阻断）</label>
          <input id="tlsFragment" type="checkbox">
          <div class="grid">
            <div>
              <label>每片字节数（最小-最大）</label>
              <input id="tlsFragmentLength" placeholder="100-200">
            </div>
            <div>
              <label>片间延迟 ms（最小-最大）</label>
              <input id="tlsFragmentInterval" placeholder="10-20">
            </div>
          </div>
          <div style="margin-top:8px">
            <button id="saveSettingsBtn2">保存设置</button>
            <button id="logoutBtn" class="secondary">退出</button>
          </div>
          <div id="settingsMsg2" class="muted"></div>
        </div>
      </div>

      <div class="card">
        <h2>可用端点</h2>
        <table>
          <thead><tr><th>主机</th><th>端口</th><th>RTT</th><th>最后发现</th></tr></thead>
          <tbody id="endpointRows"></tbody>
        </table>
      </div>

      <div class="card">
        <h2>WARP 隧道</h2>
        <div class="grid">
          <div>
            <label>WARP 端点（仅 wireguard 生效；选择后覆盖配置中的 server）</label>
            <select id="tunnelEndpoint">
              <option value="">使用配置默认（域名）</option>
            </select>
            <div id="endpointHint" class="muted" style="margin-top:4px"></div>
          </div>
          <div>
            <label>隧道协议</label>
            <select id="tunnelProtocol">
              <option value="wireguard">wireguard（UDP 2408 端点）</option>
              <option value="masque">masque（CONNECT-IP over QUIC/443）</option>
            </select>
          </div>
        </div>
        <div class="grid" style="margin-top:8px">
          <div>
            <label>MASQUE 候选端点（仅 masque 生效；勾选的按序尝试，断线后轮换）</label>
            <div id="masquePresets" style="display:flex;flex-direction:column;gap:4px;margin:4px 0"></div>
            <details style="margin:4px 0">
              <summary class="muted" style="cursor:pointer">其他端口（社区列出，未验证，UDP 443 不通时再试）</summary>
              <div id="masquePresetsExtra" style="display:flex;flex-direction:column;gap:4px;margin-top:4px"></div>
            </details>
            <label>自定义端点（可选；逗号或换行分隔，支持 ip、ip:port、[v6]:port、域名，缺省端口 443）</label>
            <textarea id="tunnelMasqueEndpoints" rows="2" placeholder="162.159.198.2:4443"></textarea>
            <div class="muted" style="margin-top:4px">候选越多，最坏情况下启动越慢（每个失败端点最多等 10 秒），建议不超过 5 到 6 个。</div>
            <label style="display:flex;gap:6px;align-items:center;font-weight:normal;margin-top:8px">
              <input type="checkbox" id="tunnelMasqueAuto" style="width:auto">
              启动时自动选择最优端点。masque：把上面的候选加上内置列表实测，保留最快的 4 个可用端点（增加几秒启动时间）；wireguard：未手选端点时，使用最近一次扫描里延迟最低的端点
            </label>
            <div style="margin-top:8px;display:flex;gap:8px;align-items:center;flex-wrap:wrap">
              <button id="masqueScanBtn" type="button">扫描测速</button>
              <select id="masqueScanMode" style="width:auto">
                <option value="quick">快速（4 个 IP 的 443 端口 + IPv6）</option>
                <option value="full">全量（4 个 IP × 7 个端口，较慢）</option>
              </select>
              <button id="masqueApplyBtn" type="button" disabled>应用结果</button>
            </div>
            <div id="masqueScanMsg" class="muted" style="margin-top:4px"></div>
            <div id="masqueScanResult" style="margin-top:4px;overflow-x:auto"></div>
          </div>
          <div>
            <label>MASQUE SNI（空 = 默认 client-masque.cloudflareclient.com）</label>
            <input id="tunnelMasqueSni" list="masqueSniList" placeholder="zt-masque.cloudflareclient.com">
            <datalist id="masqueSniList">
              <option value="client-masque.cloudflareclient.com">
              <option value="zt-masque.cloudflareclient.com">
              <option value="consumer-masque.cloudflareclient.com">
            </datalist>
          </div>
        </div>
        <div style="margin-top:8px">
          <button id="saveSettingsBtn4">保存设置</button>
        </div>
        <div id="settingsMsg4" class="muted"></div>
      </div>

      <div class="card">
        <h2>任务事件</h2>
        <pre id="events">等待 SSE 连接...</pre>
      </div>
    </div>

    <!-- ── 代理配置（ip-auto-route / tproxy）───────────────────────── -->
    <div class="page" id="page-proxy">
      <div class="card">
        <h2>ip-auto-route（nftables tproxy 全局代理）</h2>
        <div class="hint">
          启动隧道时自动应用 nftables 劫持规则与策略路由（仅支持 nftables）：
          本机/LAN 流量按 fwmark 经策略路由进入 tproxy 监听，53 端口可劫持到 DNS 劫持监听；
          停止隧道或进程退出时自动完整清理。需要 root（CAP_NET_ADMIN）与 nft。
        </div>
        <div class="switch-row">
          <input id="proxyRouteEnabled" type="checkbox">
          <span>启用 ip-auto-route（启动隧道时自动应用）</span>
        </div>
        <div class="switch-row">
          <input id="proxyIpv6" type="checkbox">
          <span>同时劫持 IPv6</span>
        </div>
        <div class="switch-row">
          <input id="proxyDnsHijack" type="checkbox">
          <span>劫持 53 端口 → DNS 劫持监听（需在路由配置页填写 DNS 劫持监听）</span>
        </div>
        <div class="switch-row">
          <input id="proxyFakeipPing" type="checkbox">
          <span>Fake-IP 网段 ping 放行（ICMP echo redirect 回本机）</span>
        </div>

        <h2 style="margin-top:8px">防回环</h2>
        <div class="hint">代理进程自身的流量必须绕过劫持规则，否则会形成回环。cgroup 需要可写 cgroup 挂载（默认自动选择）；gid 按进程有效 GID 放行（可提前 setgid）；mark 按进程 SO_MARK 放行。</div>
        <div class="grid">
          <div>
            <label>防回环机制</label>
            <select id="proxyBypassType">
              <option value="cgroup">cgroup（默认，自动降级 mark）</option>
              <option value="gid">gid（按有效 GID 放行）</option>
              <option value="mark">mark（按进程 SO_MARK 放行）</option>
            </select>
          </div>
          <div>
            <label>bypass-gid：额外放行的 GID 列表（逗号分隔）</label>
            <input id="proxyBypassGid" placeholder="7777,7778">
          </div>
          <div>
            <label>主 GID（bypass-type=gid 时把进程 egid 固定到该 GID，0 = 沿用当前）</label>
            <input id="proxyPrimaryGid" type="number" min="0" placeholder="0">
          </div>
          <div>
            <label>bypass-uid：额外放行的 UID 列表（逗号分隔）</label>
            <input id="proxyBypassUid" placeholder="1000">
          </div>
          <div>
            <label>bypass-cgroup：额外放行的 cgroup 路径（逗号分隔）</label>
            <input id="proxyBypassCgroup" placeholder="system.slice/sshd.service">
          </div>
          <div>
            <label>SO_MARK：进程出站 socket 打标（空 = 默认 255；不得与劫持 fwmark 0x80 同值）</label>
            <input id="proxySoMark" placeholder="255 或 0xff，留空自动">
          </div>
        </div>

        <h2 style="margin-top:8px">LAN 劫持（可选）</h2>
        <div class="grid">
          <div>
            <label>劫持 LAN 侧流量（需要 LAN 入口网卡）</label>
            <select id="proxyLanProxy">
              <option value="false">关闭（仅本机）</option>
              <option value="true">开启（网关模式）</option>
            </select>
          </div>
          <div>
            <label>LAN 入口网卡（逗号分隔）</label>
            <input id="proxyLanInterface" placeholder="eth0,br-lan">
          </div>
        </div>

        <div style="margin-top:8px">
          <button id="saveSettingsBtn3">保存设置</button>
        </div>
        <div id="settingsMsg3" class="muted"></div>
      </div>
    </div>
  </div>

  <script>
    const $ = (id) => document.getElementById(id);
    let eventSource = null;
    let proxyPageHidden = false;
    // 已保存的 WARP 端点覆盖值（host:port，空 = 使用配置默认域名）。
    // 用独立变量解耦 loadSettings/loadEndpoints 的并行加载顺序。
    let savedEndpoint = '';

    // 把已保存端点回填到下拉框：若扫描结果里没有该选项则补一个，
    // 避免保存值被静默丢弃导致刷新后回到默认。
    function applySavedEndpoint() {
      const sel = $('tunnelEndpoint');
      if (!sel) return;
      if (!savedEndpoint) { sel.value = ''; return; }
      let opt = [...sel.options].find((o) => o.value === savedEndpoint);
      if (!opt) {
        opt = document.createElement('option');
        opt.value = savedEndpoint;
        opt.textContent = savedEndpoint + '（已保存）';
        sel.appendChild(opt);
      }
      sel.value = savedEndpoint;
    }

    // MASQUE 候选端点预设：main 默认展示，extra 折叠（未验证）。
    const MASQUE_PRESETS = [
      { v: '162.159.198.1:443', l: '162.159.198.1:443（默认）', main: true, def: true },
      { v: '162.159.198.2:443', l: '162.159.198.2:443', main: true, def: true },
      { v: '162.159.199.1:443', l: '162.159.199.1:443', main: true, def: true },
      { v: '162.159.199.2:443', l: '162.159.199.2:443', main: true, def: true },
      { v: '[2606:4700:103::]:443', l: '[2606:4700:103::]:443（IPv6，需本机有 IPv6）', main: true, def: false },
      { v: '162.159.198.2:4443', l: '162.159.198.2:4443' },
      { v: '162.159.198.2:8443', l: '162.159.198.2:8443' },
      { v: '162.159.198.2:500', l: '162.159.198.2:500' },
      { v: '162.159.198.2:1701', l: '162.159.198.2:1701' },
      { v: '162.159.198.2:4500', l: '162.159.198.2:4500' },
      { v: '162.159.198.2:8095', l: '162.159.198.2:8095' },
    ];

    function renderMasquePresets() {
      const make = (list) => list.map((p) =>
        `<label style="display:flex;gap:6px;align-items:center;font-weight:normal"><input type="checkbox" class="mq-preset" data-v="${escapeHtml(p.v)}" style="width:auto"> ${escapeHtml(p.l)}</label>`
      ).join('');
      $('masquePresets').innerHTML = make(MASQUE_PRESETS.filter((p) => p.main));
      $('masquePresetsExtra').innerHTML = make(MASQUE_PRESETS.filter((p) => !p.main));
    }

    function splitEndpoints(text) {
      return String(text || '').split(/[,;\n]+/).map((x) => x.trim()).filter(Boolean);
    }

    // 回填：命中预设的勾选，其余放进自定义框；设置为空时默认勾选 4 个 IPv4:443。
    function applyMasqueEndpoints(saved) {
      renderMasquePresets();
      const items = splitEndpoints(saved);
      const known = new Set(MASQUE_PRESETS.map((p) => p.v));
      const checked = new Set(items.filter((x) => known.has(x)));
      if (items.length === 0) MASQUE_PRESETS.filter((p) => p.def).forEach((p) => checked.add(p.v));
      document.querySelectorAll('.mq-preset').forEach((el) => { el.checked = checked.has(el.dataset.v); });
      $('tunnelMasqueEndpoints').value = items.filter((x) => !known.has(x)).join('\n');
    }

    // 收集：按预设顺序的勾选项在前，自定义项在后，去重。
    function collectMasqueEndpoints() {
      const picked = MASQUE_PRESETS
        .filter((p) => { const el = document.querySelector(`.mq-preset[data-v="${p.v}"]`); return el && el.checked; })
        .map((p) => p.v);
      return [...new Set([...picked, ...splitEndpoints($('tunnelMasqueEndpoints').value)])].join('\n');
    }

    // 扫描测速：结果只展示，点「应用结果」才写入表单（仍需「保存设置」落库）。
    let lastMasqueScan = null;

    async function runMasqueScan() {
      const configId = tunnelConfigId();
      const msg = $('masqueScanMsg');
      if (!configId) {
        msg.textContent = '请先生成并保存一条 WARP 配置';
        msg.className = 'error';
        return;
      }
      $('masqueScanBtn').disabled = true;
      $('masqueApplyBtn').disabled = true;
      msg.textContent = '扫描中，请稍候（快速约数秒，全量可能需要 30 秒以上）...';
      msg.className = 'muted';
      try {
        // 用当前表单里的候选与 SNI，先落库，保证后端读到的就是你看到的。
        await saveSettings();
        const r = await api('/api/masque/scan', {
          method: 'POST',
          body: JSON.stringify({ config_id: configId, full: $('masqueScanMode').value === 'full' }),
        });
        lastMasqueScan = r;
        const row = (x) => `<tr><td>${escapeHtml(x.target)}</td><td>${x.ok ? x.rtt_ms + ' ms' : '不通'}</td><td class="muted">${x.ok ? '' : escapeHtml((x.error || '').slice(0, 60))}</td></tr>`;
        $('masqueScanResult').innerHTML =
          '<table><thead><tr><th>端点</th><th>握手耗时</th><th></th></tr></thead><tbody>' +
          r.endpoints.map(row).join('') + '</tbody></table>' +
          (r.snis.length
            ? '<table style="margin-top:6px"><thead><tr><th>SNI（在最快端点上测试）</th><th>耗时</th><th></th></tr></thead><tbody>' + r.snis.map(row).join('') + '</tbody></table>'
            : '');
        const ok = r.best_endpoints.length;
        msg.textContent = ok
          ? `共 ${r.endpoints.length} 个候选，${ok} 个可用；最快：${r.best_endpoints[0]}`
          : '没有任何端点可用：UDP 443 可能被封或限速，可试试全量扫描或其他端口';
        msg.className = ok ? 'ok' : 'error';
        $('masqueApplyBtn').disabled = !ok;
      } catch (err) {
        msg.textContent = '扫描失败：' + err.message;
        msg.className = 'error';
      } finally {
        $('masqueScanBtn').disabled = false;
      }
    }

    function applyMasqueScan() {
      if (!lastMasqueScan || !lastMasqueScan.best_endpoints.length) return;
      applyMasqueEndpoints(lastMasqueScan.best_endpoints.slice(0, 4).join('\n'));
      if (lastMasqueScan.best_sni) {
        const def = 'client-masque.cloudflareclient.com';
        $('tunnelMasqueSni').value = lastMasqueScan.best_sni === def ? '' : lastMasqueScan.best_sni;
      }
      $('masqueScanMsg').textContent = '已填入表单（最快的 4 个端点），记得点「保存设置」';
      $('masqueScanMsg').className = 'ok';
    }

    // 协议联动：masque 固定走默认域名端点（QUIC/UDP 443），
    // 扫描出的 WireGuard 端点对它无效，故禁用端点选择并给出提示。
    function applyProtocolUI() {
      const proto = $('tunnelProtocol');
      const sel = $('tunnelEndpoint');
      const hint = $('endpointHint');
      if (!proto || !sel || !hint) return;
      const isMasque = proto.value === 'masque';
      sel.disabled = isMasque;
      hint.textContent = isMasque
        ? 'masque 不使用此处的 WireGuard 扫描端点；请在下方「MASQUE 候选端点」填写（QUIC / UDP 443）'
        : '';
    }

    function showPage(name) {
      for (const p of ['run', 'route', 'warp', 'proxy']) {
        if (p === 'proxy' && proxyPageHidden) continue;
        $('page-' + p).classList.toggle('active', p === name);
        $('tab-' + p).classList.toggle('active', p === name);
      }
    }
    window.showPage = showPage;

    async function api(path, options = {}) {
      const response = await fetch(path, {
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
        ...options,
      });
      if (response.status === 401) {
        $('app').style.display = 'none';
        $('loginCard').style.display = 'block';
        throw new Error('unauthorized');
      }
      if (!response.ok) throw new Error((await response.text()) || response.statusText);
      const text = await response.text();
      return text ? JSON.parse(text) : null;
    }

    // 只保留一份配置：有配置时「生成」置灰、「删除」可用；启动隧道直接使用它。
    let currentConfig = null;
    async function loadConfigs() {
      const items = await api('/api/configs');
      currentConfig = items.length ? items[0] : null;
      if (currentConfig) {
        const x = currentConfig;
        $('configInfo').innerHTML = `已生成配置 #${x.id} · ${escapeHtml(x.created_at)} · ${escapeHtml(x.endpoint)}`;
        $('configInfo').className = 'ok';
      } else {
        $('configInfo').textContent = '暂无配置，请先生成';
        $('configInfo').className = 'muted';
      }
      $('genBtn').disabled = !!currentConfig || generating;
      $('delBtn').disabled = !currentConfig || generating;
    }

    async function loadEndpoints() {
      const items = await api('/api/endpoints');
      $('endpointRows').innerHTML = items.map((x) => `
        <tr><td>${escapeHtml(x.host)}</td><td>${x.port}</td><td>${x.rtt_ms} ms</td><td>${escapeHtml(x.last_seen)}</td></tr>
      `).join('') || '<tr><td colspan="4" class="muted">暂无扫描结果</td></tr>';
      const sel = $('tunnelEndpoint');
      sel.innerHTML = '<option value="">使用配置默认（域名）</option>' +
        items.map((x) => `<option value="${escapeHtml(x.host)}:${x.port}">${escapeHtml(x.host)}:${x.port} · ${x.rtt_ms}ms</option>`).join('');
      // 用持久化的 savedEndpoint 回填，而非刷新时恒为默认的 sel.value。
      applySavedEndpoint();
    }

    async function loadSettings() {
      const s = await api('/api/settings');
      $('proxy').value = s.proxy || '';
      $('apiHosts').value = (s.api_hosts || []).join('\n');
      $('scanPorts').value = (s.scan_ports || []).join(',');
      $('concurrency').value = s.scan_concurrency || 64;
      $('tlsFragment').checked = !!s.tls_fragment;
      $('tlsFragmentLength').value = s.tls_fragment_length || '';
      $('tlsFragmentInterval').value = s.tls_fragment_interval || '';
      $('tunnelMixed').value = s.tunnel_mixed_bind || '';
      $('tunnelTproxy').value = s.tunnel_tproxy_bind || '';
      $('tunnelOutbound').value = s.tunnel_outbound || 'warp';
      $('tunnelRules').value = (s.tunnel_rules || []).join('\n');
      $('tunnelDnsDirect').value = (s.tunnel_dns_direct || []).join(',');
      $('tunnelDnsWarp').value = (s.tunnel_dns_warp || []).join(',');
      $('tunnelDnsHijack').value = s.tunnel_dns_hijack_bind || '';
      $('tunnelSniff').value = s.tunnel_sniff === false ? 'false' : 'true';
      $('tunnelProtocol').value = s.tunnel_protocol || 'wireguard';
      applyMasqueEndpoints(s.tunnel_masque_endpoints);
      $('tunnelMasqueAuto').checked = !!s.tunnel_masque_auto;
      $('tunnelMasqueSni').value = s.tunnel_masque_sni || '';
      applyProtocolUI();
      // WARP 端点覆盖：独立于并行加载顺序回填（loadEndpoints 重建 select 后也会再回填一次）。
      savedEndpoint = s.tunnel_endpoint || '';
      applySavedEndpoint();
      // Fake-IP
      $('tunnelFakeipEnabled').checked = !!s.tunnel_fakeip_enabled;
      $('tunnelFakeipV4').value = s.tunnel_fakeip_range_v4 || '198.18.0.0/15';
      $('tunnelFakeipV6').value = s.tunnel_fakeip_range_v6 || '';
      // 代理配置（ip-auto-route）
      $('proxyRouteEnabled').checked = !!s.proxy_route_enabled;
      $('proxyIpv6').checked = !!s.proxy_ipv6;
      $('proxyDnsHijack').checked = s.proxy_dns_hijack !== false;
      $('proxyFakeipPing').checked = s.proxy_fakeip_ping !== false;
      $('proxyBypassType').value = s.proxy_bypass_type || 'cgroup';
      $('proxyPrimaryGid').value = s.proxy_primary_gid || 0;
      $('proxyBypassGid').value = (s.proxy_bypass_gid || []).join(',');
      $('proxyBypassUid').value = (s.proxy_bypass_uid || []).join(',');
      $('proxyBypassCgroup').value = (s.proxy_bypass_cgroup || []).join(',');
      $('proxySoMark').value = s.proxy_so_mark || '';
      $('proxyLanProxy').value = s.proxy_lan_proxy ? 'true' : 'false';
      $('proxyLanInterface').value = (s.proxy_lan_interface || []).join(',');
    }

    async function loadTunnelStatus() {
      const s = await api('/api/tunnel/status');
      const proxyTag = s.running && s.proxy_route ? ' · ip-auto-route 已应用' : '';
      if (s.running) {
        $('tunnelStatus').textContent = `运行中 · 配置 ${s.config_name || '?'} · 启动于 ${s.started_at || '?'} · 默认出站 ${s.policy}${proxyTag}`;
        $('tunnelStatus').className = 'ok';
        $('iconRunning').classList.add('active');
        $('iconStopped').classList.remove('active');
        $('tunnelStartBtn').disabled = true;
        $('tunnelStopBtn').disabled = false;
      } else {
        $('tunnelStatus').textContent = '未运行（默认出站 ' + (s.policy || 'warp') + '）';
        $('tunnelStatus').className = 'muted';
        $('iconRunning').classList.remove('active');
        $('iconStopped').classList.add('active');
        $('tunnelStartBtn').disabled = false;
        $('tunnelStopBtn').disabled = true;
      }
    }

    function tunnelConfigId() {
      return currentConfig ? Number(currentConfig.id) : null;
    }

    async function startTunnel() {
      const configId = tunnelConfigId();
      if (!configId) {
        $('tunnelMsg').textContent = '请先生成并保存一条 WARP 配置';
        $('tunnelMsg').className = 'error';
        return;
      }
      $('tunnelMsg').textContent = '启动中...';
      $('tunnelMsg').className = 'muted';
      try {
        // 启动参数统一来自面板表单，先落库再启动，保证「网页即唯一配置面」。
        await saveSettings();
        await api('/api/tunnel/start', {
          method: 'POST',
          body: JSON.stringify({ config_id: configId, server: $('tunnelEndpoint').value || null }),
        });
        $('tunnelMsg').textContent = '已启动';
        $('tunnelMsg').className = 'ok';
        await loadTunnelStatus();
      } catch (err) {
        $('tunnelMsg').textContent = '启动失败：' + err.message;
        $('tunnelMsg').className = 'error';
        await loadTunnelStatus();
      }
    }

    async function stopTunnel() {
      try {
        await api('/api/tunnel/stop', { method: 'POST' });
        $('tunnelMsg').textContent = '已停止（ip-auto-route 已清理）';
        $('tunnelMsg').className = 'ok';
      } catch (err) {
        $('tunnelMsg').textContent = '停止失败：' + err.message;
        $('tunnelMsg').className = 'error';
      }
      await loadTunnelStatus();
    }

    function escapeHtml(value) {
      return String(value).replace(/[&<>"']/g, (c) => ({
        '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
      }[c]));
    }

    async function deleteConfig() {
      if (!currentConfig) return;
      if (!confirm('删除当前 WARP 配置？删除后可重新生成。')) return;
      try {
        await api(`/api/configs/${currentConfig.id}`, { method: 'DELETE' });
        $('actionMsg').textContent = '配置已删除，可重新生成';
        $('actionMsg').className = 'ok';
      } catch (err) {
        $('actionMsg').textContent = '删除失败：' + err.message;
        $('actionMsg').className = 'error';
      }
      await loadConfigs();
    }

    function startEvents() {
      if (eventSource) eventSource.close();
      eventSource = new EventSource('/api/events');
      eventSource.addEventListener('job', (e) => {
        const data = JSON.parse(e.data);
        const line = `[${new Date().toLocaleTimeString()}] ${data.event} ${data.job_id} ${JSON.stringify(data.data)}\n`;
        $('events').textContent += line;
        $('events').scrollTop = $('events').scrollHeight;
        if (data.event === 'done' || data.event === 'error') {
          generating = false;
          loadConfigs().catch(() => {});
        }
      });
    }

    // 非 Linux（如 Windows）不支持 ip-auto-route：隐藏「代理配置」页签。
    async function applyPlatform() {
      try {
        const r = await fetch('/api/auth-mode', { credentials: 'same-origin' });
        const mode = r.ok ? await r.json() : {};
        if (mode.proxy_route_supported === false) {
          $('tab-proxy').style.display = 'none';  // 页面本身保留在 DOM 中（表单字段仍被读写），但不可达
          proxyPageHidden = true;
        }
      } catch (_) {}
    }

    async function enterApp() {
      await applyPlatform();
      $('loginCard').style.display = 'none';
      $('app').style.display = 'block';
      $('loginMsg').textContent = '';
      await Promise.all([loadSettings(), loadConfigs(), loadEndpoints(), loadTunnelStatus()]);
      startEvents();
    }

    $('loginForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      $('loginMsg').textContent = '登录中...';
      try {
        await api('/api/login', {
          method: 'POST',
          body: JSON.stringify({ username: $('username').value, password: $('password').value }),
        });
        await enterApp();
      } catch (err) {
        $('loginMsg').textContent = '登录失败：' + err.message;
        $('loginMsg').className = 'error';
      }
    });

    (async function bootstrap() {
      try {
        const r = await fetch('/api/auth-mode', { credentials: 'same-origin' });
        const mode = r.ok ? await r.json() : { auth_required: true };
        if (!mode.auth_required) {
          await enterApp();
          return;
        }
        await api('/api/tunnel/status');
        await enterApp();
      } catch (_) {
        // api() 在 401 时已切到登录页
      }
    })();

    let generating = false;
    $('genBtn').addEventListener('click', async () => {
      if (currentConfig) return;
      generating = true;
      $('genBtn').disabled = true;
      $('delBtn').disabled = true;
      $('actionMsg').textContent = '正在生成，请看任务事件...';
      $('actionMsg').className = 'muted';
      try {
        await api('/api/generate', { method: 'POST', body: JSON.stringify({}) });
        // 生成完成后由 SSE 的 done/error 事件触发 loadConfigs() 刷新按钮状态。
      } catch (err) {
        generating = false;
        $('actionMsg').textContent = '失败：' + err.message;
        $('actionMsg').className = 'error';
        await loadConfigs().catch(() => {});
      }
    });
    $('delBtn').addEventListener('click', deleteConfig);

    $('scanBtn').addEventListener('click', async () => {
      $('scanBtn').disabled = true;
      $('actionMsg').textContent = '正在扫描端点，请看任务事件...';
      $('actionMsg').className = 'muted';
      try {
        await api('/api/scan', { method: 'POST' });
      } catch (err) {
        $('actionMsg').textContent = '失败：' + err.message;
        $('actionMsg').className = 'error';
      } finally {
        $('scanBtn').disabled = false;
      }
    });

    function collectSettings() {
      const numList = (v) => v.split(',').map((x) => Number(x.trim())).filter((x) => Number.isInteger(x) && x > 0);
      const strList = (v) => v.split(',').map((x) => x.trim()).filter(Boolean);
      return {
        proxy: $('proxy').value || null,
        api_hosts: $('apiHosts').value.split('\n').map((x) => x.trim()).filter(Boolean),
        scan_ports: $('scanPorts').value.split(',').map((x) => Number(x.trim())).filter(Boolean),
        scan_concurrency: Number($('concurrency').value) || 64,
        tls_fragment: $('tlsFragment').checked,
        tls_fragment_length: $('tlsFragmentLength').value.trim(),
        tls_fragment_interval: $('tlsFragmentInterval').value.trim(),
        tunnel_mixed_bind: $('tunnelMixed').value.trim(),
        tunnel_tproxy_bind: $('tunnelTproxy').value || '',
        tunnel_outbound: $('tunnelOutbound').value || 'warp',
        tunnel_protocol: $('tunnelProtocol').value || 'wireguard',
        tunnel_endpoint: $('tunnelEndpoint').value || '',
        tunnel_masque_endpoints: collectMasqueEndpoints(),
        tunnel_masque_auto: $('tunnelMasqueAuto').checked,
        tunnel_masque_sni: $('tunnelMasqueSni').value.trim(),
        tunnel_rules: $('tunnelRules').value.split('\n').map((x) => x.trim()).filter(Boolean),
        tunnel_dns_direct: $('tunnelDnsDirect').value.split(',').map((x) => x.trim()).filter(Boolean),
        tunnel_dns_warp: $('tunnelDnsWarp').value.split(',').map((x) => x.trim()).filter(Boolean),
        tunnel_dns_hijack_bind: $('tunnelDnsHijack').value || '',
        tunnel_sniff: $('tunnelSniff').value !== 'false',
        tunnel_fakeip_enabled: $('tunnelFakeipEnabled').checked,
        tunnel_fakeip_range_v4: $('tunnelFakeipV4').value.trim() || '198.18.0.0/15',
        tunnel_fakeip_range_v6: $('tunnelFakeipV6').value.trim(),
        proxy_route_enabled: $('proxyRouteEnabled').checked,
        proxy_ipv6: $('proxyIpv6').checked,
        proxy_dns_hijack: $('proxyDnsHijack').checked,
        proxy_fakeip_ping: $('proxyFakeipPing').checked,
        proxy_bypass_type: $('proxyBypassType').value || 'cgroup',
        proxy_primary_gid: Number($('proxyPrimaryGid').value) || 0,
        proxy_bypass_gid: numList($('proxyBypassGid').value),
        proxy_bypass_uid: numList($('proxyBypassUid').value),
        proxy_bypass_cgroup: strList($('proxyBypassCgroup').value),
        proxy_so_mark: $('proxySoMark').value.trim(),
        proxy_lan_proxy: $('proxyLanProxy').value === 'true',
        proxy_lan_interface: strList($('proxyLanInterface').value),
      };
    }

    async function saveSettings() {
      await api('/api/settings', { method: 'PUT', body: JSON.stringify(collectSettings()) });
    }

    for (const [btn, msg] of [
      ['saveSettingsBtn', 'settingsMsg'],
      ['saveSettingsBtn2', 'settingsMsg2'],
      ['saveSettingsBtn3', 'settingsMsg3'],
      ['saveSettingsBtn4', 'settingsMsg4'],
    ]) {
      $(btn).addEventListener('click', async () => {
        try {
          await saveSettings();
          $(msg).textContent = '已保存';
          $(msg).className = 'ok';
        } catch (err) {
          $(msg).textContent = '保存失败：' + err.message;
          $(msg).className = 'error';
        }
      });
    }

    $('logoutBtn').addEventListener('click', async () => {
      await api('/api/logout', { method: 'POST' });
      if (eventSource) eventSource.close();
      const r = await fetch('/api/auth-mode', { credentials: 'same-origin' });
      const mode = r.ok ? await r.json() : { auth_required: true };
      if (!mode.auth_required) {
        await Promise.all([loadSettings(), loadConfigs(), loadEndpoints(), loadTunnelStatus()]);
        startEvents();
      } else {
        $('app').style.display = 'none';
        $('loginCard').style.display = 'block';
      }
    });

    $('masqueScanBtn').addEventListener('click', runMasqueScan);
    $('masqueApplyBtn').addEventListener('click', applyMasqueScan);
    $('tunnelStartBtn').addEventListener('click', startTunnel);
    $('tunnelStopBtn').addEventListener('click', stopTunnel);
    // 协议切换：masque 固定走默认域名端点（UDP 443），禁用并提示端点选择。
    $('tunnelProtocol').addEventListener('change', applyProtocolUI);
    // 没有「刷新状态」按钮后，定时轮询以保持状态图标与实际一致。
    setInterval(() => {
      if (document.hidden || $('app').style.display === 'none') return;
      loadTunnelStatus().catch(() => {});
    }, 5000);

    window.deleteConfig = deleteConfig;
  </script>
</body>
</html>
"##;
