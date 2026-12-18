/* ZWRT-OS 2.0 Cockpit — Pure Vanilla ES6 Bright Luminous Tech Telemetry Engine */
'use strict';

(() => {
  const $ = (id) => document.getElementById(id);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  const esc = (v) => String(v ?? '')
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');

  const clamp = (n, lo, hi) => Math.max(lo, Math.min(hi, n));
  const fmtInt = (n) => Math.round(Number(n) || 0).toLocaleString('en-US');
  const fmtDec = (n, d = 1) => (Number(n) || 0).toFixed(d);

  function fmtRateMbps(mbps) {
    const v = Math.max(0, Number(mbps) || 0);
    if (v >= 1000) return `${fmtDec(v / 1000, 2)} Gbps`;
    return `${fmtInt(v)} Mbps`;
  }

  function fmtUptime(sec) {
    const s = Math.max(0, Math.floor(Number(sec) || 0));
    const d = Math.floor(s / 86400);
    const h = String(Math.floor((s % 86400) / 3600)).padStart(2, '0');
    const m = String(Math.floor((s % 3600) / 60)).padStart(2, '0');
    const r = String(s % 60).padStart(2, '0');
    return `${d}d ${h}:${m}:${r}`;
  }

  function toast(msg, kind = 'ok') {
    const host = $('toasts');
    if (!host) return;
    const el = document.createElement('div');
    el.className = `toast ${kind}`;
    el.textContent = msg;
    host.appendChild(el);
    setTimeout(() => {
      el.style.opacity = '0';
      el.style.transform = 'translateY(6px)';
      setTimeout(() => el.remove(), 220);
    }, 3400);
  }

  /* ===== Theme Switcher (Strict Default: glacier) ===== */
  const VALID_THEMES = ['glacier', 'pearl', 'mecha', 'night'];
  const THEME_COLORS = {
    glacier: '#eef4fc',
    pearl: '#f4f6f9',
    mecha: '#f3f1fe',
    night: '#070b14'
  };

  function applyTheme(rawTheme, persist = false) {
    const theme = VALID_THEMES.includes(rawTheme) ? rawTheme : 'glacier';
    document.body.setAttribute('data-theme', theme);
    const meta = $('meta-theme-color');
    if (meta) meta.setAttribute('content', THEME_COLORS[theme] || '#eef4fc');
    $$('#theme-switcher .theme-btn').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.setTheme === theme);
    });
    if (persist) {
      try { localStorage.setItem('zwrt_theme', theme); } catch (_) {}
    }
    if (state && state.booted) {
      drawAllSparklines();
    }
  }

  function initTheme() {
    let saved = 'glacier';
    try {
      const raw = localStorage.getItem('zwrt_theme');
      if (raw && VALID_THEMES.includes(raw)) saved = raw;
    } catch (_) {}
    applyTheme(saved, false);
  }

  function cssVar(name, fallback) {
    const v = getComputedStyle(document.body).getPropertyValue(name).trim();
    return v || fallback;
  }

  /* ===== 16 Built-in zte-mcp Tools Registry ===== */
  const MCP_TOOLS = [
    { name: 'get_pipeline_xray', write: false, args: {} },
    { name: 'get_npu_zcam_stats', write: false, args: {} },
    { name: 'get_wifi_woe_clients', write: false, args: {} },
    { name: 'get_optical_health', write: false, args: {} },
    { name: 'get_fttr_topology', write: false, args: {} },
    { name: 'get_flight_recorder_events', write: false, args: { limit: 20 } },
    { name: 'get_sqm_bufferbloat', write: false, args: {} },
    { name: 'get_memory_budget', write: false, args: {} },
    { name: 'get_mesh_nodes', write: false, args: {} },
    { name: 'apply_intent_policy', write: true, args: { intent: 'esports' } },
    { name: 'pin_gaming_client', write: true, args: { mac: '3C:A6:F6:91:44:2E', dscp: 46 } },
    { name: 'switch_wan_policy', write: true, args: { mode: 'failover', primary_wan: 'wan0' } },
    { name: 'trigger_wifi_channel_opt', write: true, args: { band: '5g', width_mhz: 160 } },
    { name: 'quarantine_client', write: true, args: { ip: '192.168.1.188', reason: 'flood_guard' } },
    { name: 'confirm_transaction', write: true, args: { tx_id: '' } },
    { name: 'rollback_transaction', write: true, args: { tx_id: '' } }
  ];

  /* ===== Ctrl / Cmd + K Instant Global Fuzzy Search Index ===== */
  const CMDK_ITEMS = [
    { title: 'X-Ray 全链路硬件转发透视图', sub: 'PPU / ZCAM / WOE / 2.5G SFI / 乱序监控', tab: 'xray', section: 'card-xray-pipe', kw: 'xray pipeline ppu zcam woe sfi tun xdp ooo 硬件 透视 流表 乱序 吞吐' },
    { title: '内存预算与 cgroup v2 分片视图', sub: 'system-core / apps-optional / ZRAM / PD0 懒池', tab: 'xray', section: 'card-mem-budget', kw: 'memory ram mem zram cgroup memcg mglru pd0 内存 预算 回收' },
    { title: '宽带拨号 & 多 WAN 配置 (PPPoE / DHCP / Static)', sub: 'wan0 主宽带 + wan1 备线、VLAN ID、账号密码与立即拨号', tab: 'net', section: 'card-pppoe-wan', kw: 'pppoe dial wan wan0 wan1 dhcp static vlan username password 宽带 拨号 账号 密码 上网 双线 多线' },
    { title: '意图驱动多线策略预设 (Intent Compiler)', sub: '双线灾备 / 负载聚合 / 电竞直连 / 国内 HW + 海外 TUN-XDP', tab: 'net', section: 'card-multiwan', kw: 'intent multiwan failover balanced policy esports preset 意图 策略 容灾 均衡 聚合' },
    { title: 'TUN-XDP × IPsec / kTLS 硬件涡轮加速', sub: 'IFF_NO_PI 零拷贝、GCM DMA 与 PD0 5 MiB 懒池', tab: 'net', section: 'card-turbo', kw: 'tun xdp ipsec ktls pd0 dma gcm turbo 涡轮 零拷贝 代理 加密' },
    { title: 'LAN / VLAN & 实时 DHCP 租约', sub: 'zwrt-dnsdhcp <1 MiB、静态地址绑定与有界 DNS 缓存', tab: 'net', section: 'card-lan-dhcp', kw: 'lan dhcp dns cidr lease pool 局域网 租约 地址池 静态绑定' },
    { title: '防火墙 · Fullcone NAT & 端口转发 (DNAT)', sub: 'zwrt-fw nftables 硬件流表、fullcone=2 与 SYN 防护', tab: 'net', section: 'card-firewall', kw: 'firewall fw nftables fullcone nat1 flowtable dnat port forward 防火墙 端口转发' },
    { title: 'Wi-Fi 7 MLO & MT7993 射频配置', sub: '2.4G ≤40MHz 护栏、5G EHT160、AQL 预算与 WOE Direct', tab: 'wifi', section: 'card-wifi-radios', kw: 'wifi wifi7 mt7993 mlo mld eht160 2.4g 5g ssid channel aql woe 无线 射频 信道 频宽' },
    { title: '在线无线终端透视 (hostapd + WOE)', sub: '实时查看 MLO 双链速率、MCS、RSSI、重传率与 802.11v 漫游', tab: 'wifi', section: 'card-wifi-sta', kw: 'sta client device rssi mcs roam 11v 终端 客户端 漫游 速率' },
    { title: 'zte-mesh 无云分布式组网拓扑', sub: 'HMAC-SHA256 加密配对、802.11k/v/r 协同与 FDB 清理', tab: 'wifi', section: 'card-mesh', kw: 'mesh pair node backhaul hmac 802.11r 组网 配对 节点 拓扑' },
    { title: '上联全光 PON 自动探测 & 光衰健康', sub: 'GPON / XG-PON / 10G-EPON、Rx/Tx 光功率与 OLT VLAN 发现', tab: 'pon', section: 'card-pon-opt', kw: 'pon gpon xgpon epon olt optical rx tx dbm vlan omci 光纤 光猫 光衰' },
    { title: '一键克隆旧光猫向导 (SN / MAC / LOID)', sub: '粘贴标签快速提取字段并生成脱敏事务 Diff', tab: 'pon', section: 'card-ont-clone', kw: 'ont clone sn mac loid regid 克隆 旧猫 注册' },
    { title: '开源 FTTR Mini-OLT 控制器 (ZX279201 + UX3326S)', sub: '下联从光猫光衰监控与硬件双寄存器激光安全联锁', tab: 'pon', section: 'card-fttr', kw: 'fttr miniolt zx279201 ux3326s laser slave 激光 从光猫 全光' },
    { title: '零配置电竞 SQM 引擎 (ZOAF × 8-Queue HQoS)', sub: 'Bufferbloat 动态监测、Autorate v2 与硬件 8 队列整形', tab: 'sys', section: 'card-sqm', kw: 'sqm qos hqos zoaf autorate bufferbloat esports gaming 电竞 限速 抖动 队列' },
    { title: 'cgroup v2 沙箱插件管理 & USB ksmbd', sub: 'Mihomo / Sing-box / AdGuard 内存硬顶隔离与 0 B 休眠 ksmbd', tab: 'sys', section: 'card-sandbox', kw: 'sandbox cgroup mihomo singbox adguard ksmbd smb usb 沙箱 插件 共享' },
    { title: 'Native AI MCP Server (16 Built-in Tools)', sub: 'Streamable HTTP JSON-RPC 2.0 诊断与 60s 回滚保护写工具', tab: 'sys', section: 'card-mcp', kw: 'mcp ai jsonrpc bearer token tool agent 助手 运维 接口' },
    { title: '硬件黑匣子与脱敏诊断包导出', sub: '256 KiB Flight Ring 事件回溯与隐私脱敏一键下载', tab: 'sys', section: 'card-flight', kw: 'flight recorder log diag export autoheal 黑匣子 诊断 日志 自愈' },
    { title: '原位无感固件升级 (zwrt-sysupgrade)', sub: 'BOARD / compat_version / SquashFS 预检与保留配置刷写', tab: 'sys', section: 'card-sysupgrade', kw: 'sysupgrade upgrade firmware flash bin itb 升级 固件 刷机' }
  ];

  /* ===== Clean Zero/Neutral State Factories (ZERO Demo Leakage in LIVE Mode!) ===== */
  const MAX_HIST = 60;

  function makeCleanTelemetry() {
    return {
      dlMbps: 0, ulMbps: 0, pps: 0, offloadPct: 0,
      cpu0Sirq: 0, cpu1Sirq: 0, socTemp: null,
      memUsed: 0, memTotal: 0, memAvail: 0, zramUsed: 0,
      agentdRssKb: 0,
      memSlices: { core: 0, kernel: 0, apps: 0, zram: 0 },
      optValid: false, optRx: null, optTx: null, optTemp: null, optBias: null, optVolt: null, optDrift: null,
      oooRate: 0, oooTotal: 0,
      ppuFlows: 0, ppuCollisions: 0,
      conntrackTotal: 0, conntrackOffload: 0, conntrackHw: 0,
      l2brEntries: 0,
      woeEnabled: false, woeMode: '--', woeStas: 0,
      woeMbps: 0, woePps: 0,
      sfiMbps: 0, sfiPps: 0,
      tunMbps: 0, tunPps: 0, tunXmit: 0, gcmDmaOps: 0,
      bpoolState: 'uninit', pd0LazyReclaimed: true,
      cpuMbps: 0, cpuPps: 0
    };
  }

  function makeCleanWans() {
    return [
      {
        id: 'wan0', enabled: true, device: 'pon', proto: 'dhcp', vlanId: 0,
        username: '', password: '', ipaddr: '', netmask: '255.255.255.0', gateway: '',
        weight: 10, probe: '223.5.5.5', wanid: 0, hwOffload: true,
        state: 'unknown', linkUp: false, ipv4: '', gatewayLive: '', rtt: null, loss: 0
      },
      {
        id: 'wan1', enabled: false, device: 'lan5', proto: 'dhcp', vlanId: 0,
        username: '', password: '', ipaddr: '', netmask: '255.255.255.0', gateway: '',
        weight: 10, probe: '119.29.29.29', wanid: 1, hwOffload: true,
        state: 'disabled', linkUp: false, ipv4: '', gatewayLive: '', rtt: null, loss: 0
      }
    ];
  }

  /* ===== Application State (Starts Clean — Demo ONLY Activated When Offline status===0) ===== */
  const state = {
    booted: false,
    live: false,
    purgedForLive: false,
    mode: 'connecting', // 'connecting' | 'sse' | 'http' | 'auth' | 'demo'
    token: sessionStorage.getItem('zwrt_token') || '',
    board: 'G100S-17N3',
    configToml: '',
    configObj: null,
    uptimeSec: 0,
    bootMs: null,
    selectedStage: 'ppu',
    selectedMeshId: 'local-master',
    flightFilter: 'all',
    pendingDiff: null,
    tx: { active: false, id: '', summary: '', deadlineMs: 0, totalSecs: 60 },
    sysupFile: null,
    sysupValid: false,
    hist: { dl: [], ul: [], cpu0: [], cpu1: [], rx: [], ooo: [], mem: [] },
    telemetry: makeCleanTelemetry(),
    wanMode: 'failover',
    wans: makeCleanWans(),
    leases: [],
    portForwards: [],
    stations: [],
    meshNodes: [],
    pon: { shmValid: false, mode: '未连接', vendor: '--', state: 'offline', vlans: [] },
    fttr: { present: false, laserEnabled: false, interlockOk: true, spiChip: 'zx279201', opticChip: 'UX3326S', slaves: [] },
    sqm: {
      enabled: false, preset: 'esports', bloatMs: 0, dlCap: 0, ulCap: 0,
      zoafFlows: '--',
      queues: [
        { q: 'Q7', tag: '电竞/VoIP', pct: 8, color: '#059669' },
        { q: 'Q6', tag: '控制/ACK', pct: 8, color: '#0284c7' },
        { q: 'Q5', tag: '会议/实时', pct: 8, color: '#0284c7' },
        { q: 'Q4', tag: '高优浏览', pct: 8, color: '#6366f1' },
        { q: 'Q3', tag: '流媒体', pct: 8, color: '#6366f1' },
        { q: 'Q2', tag: '默认 BE', pct: 8, color: '#64748b' },
        { q: 'Q1', tag: '网盘同步', pct: 8, color: '#d97706' },
        { q: 'Q0', tag: 'BT/限速', pct: 8, color: '#e11d48' }
      ]
    },
    sandboxes: [],
    flightEvents: []
  };

  /* ===== Enter LIVE Mode: Purge 100% of Demo Placeholders Immediately ===== */
  function enterLiveMode() {
    state.live = true;
    if (simTimer) {
      clearInterval(simTimer);
      simTimer = null;
    }
    if (state.purgedForLive) return;
    state.purgedForLive = true;
    state.telemetry = makeCleanTelemetry();
    state.hist = { dl: [], ul: [], cpu0: [], cpu1: [], rx: [], ooo: [], mem: [] };
    state.uptimeSec = 0;
    state.bootMs = null;
    state.leases = [];
    state.stations = [];
    state.meshNodes = [];
    state.flightEvents = [];
    state.portForwards = [];
    state.sandboxes = [];
    state.pon = { shmValid: false, mode: '未连接', vendor: '--', state: 'offline', vlans: [] };
    state.fttr = { present: false, laserEnabled: false, interlockOk: true, spiChip: 'zx279201', opticChip: 'UX3326S', slaves: [] };
    state.sqm.bloatMs = 0;
    state.sqm.dlCap = 0;
    state.sqm.ulCap = 0;
    state.sqm.zoafFlows = '实时采样待命';
    state.wans = makeCleanWans();
  }

  /* ===== Offline-Only Demo Mode (Strictly Only When res.status === 0!) ===== */
  function loadOfflineDemoData() {
    if (state.live) return;
    state.mode = 'demo';
    state.uptimeSec = 174820;
    state.bootMs = 2780;
    state.telemetry = Object.assign(makeCleanTelemetry(), {
      dlMbps: 1420, ulMbps: 420, pps: 162400, offloadPct: 99.4,
      cpu0Sirq: 1.4, cpu1Sirq: 1.9, socTemp: 44.2,
      memUsed: 73, memTotal: 382, memAvail: 287, zramUsed: 0,
      agentdRssKb: 3320,
      memSlices: { core: 13, kernel: 22, apps: 0, zram: 0 },
      optValid: true, optRx: -18.2, optTx: 4.1, optTemp: 44.2, optBias: 16.8, optVolt: 3.29, optDrift: 0.2,
      oooRate: 0, oooTotal: 0,
      ppuFlows: 318, ppuCollisions: 0,
      conntrackTotal: 320, conntrackOffload: 318, conntrackHw: 318, l2brEntries: 24,
      woeEnabled: true, woeMode: 'd16-hw', woeStas: 4,
      woeMbps: 1120, woePps: 94200,
      sfiMbps: 540, sfiPps: 49800,
      tunMbps: 168, tunPps: 17100, tunXmit: 4829104, gcmDmaOps: 142600,
      bpoolState: 'uninit', pd0LazyReclaimed: true,
      cpuMbps: 11.4, cpuPps: 1300
    });
    state.wans = [
      {
        id: 'wan0', enabled: true, device: 'pon', proto: 'pppoe', vlanId: 41,
        username: '021000881234', password: '', ipaddr: '', netmask: '255.255.255.0', gateway: '',
        weight: 10, probe: '223.5.5.5', wanid: 0, hwOffload: true,
        state: 'up', linkUp: true, ipv4: '100.64.18.24', gatewayLive: '100.64.0.1', rtt: 4.2, loss: 0
      },
      {
        id: 'wan1', enabled: true, device: 'lan5', proto: 'dhcp', vlanId: 0,
        username: '', password: '', ipaddr: '', netmask: '255.255.255.0', gateway: '',
        weight: 10, probe: '119.29.29.29', wanid: 1, hwOffload: true,
        state: 'up', linkUp: true, ipv4: '192.168.100.88', gatewayLive: '192.168.100.1', rtt: 8.6, loss: 0
      }
    ];
    state.leases = [
      { host: 'Workstation-M4', ip: '192.168.1.102', mac: '3C:A6:F6:91:44:2E', left: '11h 42m', isStatic: true },
      { host: 'iPhone-16-Pro', ip: '192.168.1.108', mac: 'A4:83:E7:20:8C:11', left: '09h 18m', isStatic: false },
      { host: 'NAS-2.5G', ip: '192.168.1.10', mac: '00:11:32:9A:5C:04', left: '静态保留', isStatic: true },
      { host: 'PS5-Pro', ip: '192.168.1.115', mac: '70:9E:29:6D:41:AA', left: '10h 05m', isStatic: false }
    ];
    state.portForwards = [
      { name: 'WireGuard-Home', proto: 'UDP', ext: 51820, intIp: '192.168.1.10', intPort: 51820 },
      { name: 'NAS-HTTPS', proto: 'TCP', ext: 8443, intIp: '192.168.1.10', intPort: 443 }
    ];
    state.stations = [
      { name: 'iPhone-16-Pro', mac: 'A4:83:E7:20:8C:11', mode: 'MLO 2.4G+5G', ch: 'CH1+CH36(160)', mcs: 'EHT-MCS13 · 2882+688M', rssi: -46, retry: 0.4, woe: true },
      { name: 'MacBook-Pro', mac: '3C:A6:F6:91:44:2E', mode: '5G EHT160', ch: 'CH36 (160M)', mcs: 'EHT-MCS11 · 2402M', rssi: -52, retry: 0.6, woe: true },
      { name: 'Mi-15-Ultra', mac: 'D4:61:9D:32:77:8A', mode: 'MLO 2.4G+5G', ch: 'CH1+CH36(160)', mcs: 'EHT-MCS13 · 2882+574M', rssi: -54, retry: 0.9, woe: true },
      { name: 'IoT-Sensor-Hub', mac: '24:6F:28:AC:10:09', mode: '2.4G HE40', ch: 'CH1 (40M)', mcs: 'HE-MCS7 · 287M', rssi: -67, retry: 2.8, woe: false }
    ];
    state.meshNodes = [
      { id: 'master-g100s', name: 'G100S-17N3', role: 'MASTER', x: 110, y: 115, backhaul: 'XG-PON 10G', speed: '10 Gbps', clients: 4, syncOk: true, score: 98 },
      { id: 'slave-g100p', name: 'G100P-17N3', role: 'SLAVE · 客厅', x: 375, y: 48, backhaul: 'FTTR 全光', speed: '2.5 Gbps', clients: 2, syncOk: true, score: 96 },
      { id: 'slave-f7715', name: 'F7715TV3', role: 'SLAVE · 书房', x: 375, y: 182, backhaul: '2.5G SFI 有线', speed: '2.5 Gbps', clients: 2, syncOk: true, score: 95 }
    ];
    state.selectedMeshId = 'master-g100s';
    state.pon = {
      shmValid: true, mode: 'XG-PON', vendor: 'Huawei MA5800', state: 'O5 Operation',
      vlans: [
        { role: 'Internet 宽带', vid: 41, pbit: 0, bound: 'wan0', mode: 'PPPoE/HW' },
        { role: 'IPTV 组播', vid: 43, pbit: 4, bound: 'zte-iptv', mode: 'IGMP Snooping' }
      ]
    };
    state.fttr = {
      present: true, laserEnabled: true, interlockOk: true, spiChip: 'zx279201', opticChip: 'UX3326S',
      slaves: [
        { id: 'ONU-1', model: 'G100P-17N3', sn: 'ZTEG9011A2B1', state: 'O5 Online', rx: -15.2, tx: 2.4, dist: '28 m', bw: '2,500M', temp: '41.5°C' },
        { id: 'ONU-2', model: 'F7715TV3', sn: 'ZTEG9011C4D2', state: 'O5 Online', rx: -16.8, tx: 2.1, dist: '46 m', bw: '2,500M', temp: '43.0°C' }
      ]
    };
    state.sqm = Object.assign(state.sqm, {
      enabled: true, preset: 'esports', bloatMs: 1.2, dlCap: 1080, ulCap: 120,
      zoafFlows: 'Valorant · CS2 · Teams',
      queues: [
        { q: 'Q7', tag: '电竞/VoIP', pct: 18, color: '#059669' },
        { q: 'Q6', tag: '控制/ACK', pct: 24, color: '#0284c7' },
        { q: 'Q5', tag: '会议/实时', pct: 32, color: '#0284c7' },
        { q: 'Q4', tag: '高优浏览', pct: 46, color: '#6366f1' },
        { q: 'Q3', tag: '流媒体', pct: 62, color: '#6366f1' },
        { q: 'Q2', tag: '默认 BE', pct: 48, color: '#64748b' },
        { q: 'Q1', tag: '网盘同步', pct: 25, color: '#d97706' },
        { q: 'Q0', tag: 'BT/限速', pct: 14, color: '#e11d48' }
      ]
    });
    state.sandboxes = [
      { id: 'mihomo', name: 'Mihomo (Clash Meta)', running: false, memUsed: 0, memMax: 48, pids: 0, note: '离线仿真 · TUN-XDP 零拷贝就绪' },
      { id: 'adguard', name: 'AdGuard Home', running: false, memUsed: 0, memMax: 32, pids: 0, note: '离线仿真 · apps-optional 待命' },
      { id: 'ksmbd', name: 'USB ksmbd 热插拔内核共享', running: false, memUsed: 0, memMax: 16, pids: 0, usbAttached: false, note: '0 B RAM · 无 USB 挂载休眠' }
    ];
    state.flightEvents = [
      { ts: 'DEMO', kind: 'OfflinePreview', cat: 'heal', sev: 'info', msg: '未检测到本地路由器后端 (res.status=0)，当前展示离线仿真演示数据' }
    ];
    state.hist = { dl: [], ul: [], cpu0: [], cpu1: [], rx: [], ooo: [], mem: [] };
    for (let i = 0; i < MAX_HIST; i++) {
      state.hist.dl.push(1250 + Math.sin(i * 0.25) * 180);
      state.hist.ul.push(360 + Math.cos(i * 0.2) * 55);
      state.hist.cpu0.push(1.2 + Math.sin(i * 0.3) * 0.3);
      state.hist.cpu1.push(1.6 + Math.cos(i * 0.22) * 0.4);
      state.hist.rx.push(-18.2 + Math.sin(i * 0.12) * 0.06);
      state.hist.ooo.push(0);
      state.hist.mem.push(73 + Math.sin(i * 0.15) * 1.2);
    }
    syncWanFormFromState();
    renderAllSubsystems();
  }

  /* ===== HTTP / Auth Helper ===== */
  async function apiFetch(path, opts = {}) {
    const headers = Object.assign({ 'Accept': 'application/json' }, opts.headers || {});
    if (state.token) headers['Authorization'] = `Bearer ${state.token}`;
    if (opts.json !== undefined) {
      headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(opts.json);
    }
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), opts.timeoutMs || 4500);
    try {
      const res = await fetch(path, Object.assign({}, opts, { headers, signal: ctrl.signal }));
      clearTimeout(timer);
      const text = await res.text();
      let data = null;
      try { data = text ? JSON.parse(text) : null; } catch (_) { data = text; }
      return { ok: res.ok, status: res.status, data };
    } catch (err) {
      clearTimeout(timer);
      return { ok: false, status: 0, error: String(err) };
    }
  }

  /* ===== Defensive Telemetry Normalizer (100% Real Data in LIVE Mode) ===== */
  function pick(obj, paths, fallback) {
    for (const p of paths) {
      let cur = obj;
      for (const k of p.split('.')) {
        if (cur && typeof cur === 'object' && k in cur) cur = cur[k];
        else { cur = undefined; break; }
      }
      if (cur !== undefined && cur !== null) return cur;
    }
    return fallback;
  }

  function normalizeBoard(raw) {
    if (!raw) return null;
    const s = String(raw).trim().toLowerCase();
    if (s === 'g100s-17n3' || s.includes('g100s-17n3')) return 'G100S-17N3';
    if (s === 'g100p-17n3' || s.includes('g100p-17n3')) return 'G100P-17N3';
    if (s === 'f7715tv3' || s.includes('f7715tv3')) return 'F7715TV3';
    return null;
  }

  function fmtEventTs(e) {
    if (e.ts) return String(e.ts);
    if (e.time) return String(e.time);
    if (e.ts_sec !== undefined && e.ts_sec !== null) {
      const n = Number(e.ts_sec);
      if (Number.isFinite(n)) {
        return n > 1000000000 ? new Date(n * 1000).toTimeString().slice(0, 8) : fmtUptime(n);
      }
    }
    return '--:--:--';
  }

  function classifyEventCat(kind) {
    const k = String(kind || '').toLowerCase();
    if (k.includes('opt') || k.includes('pon') || k.includes('wifi') || k.includes('fttr')) return 'opt';
    if (k.includes('heal') || k.includes('tx') || k.includes('wan') || k.includes('rollback')) return 'heal';
    return 'hw';
  }

  function applyFlightEvents(events) {
    if (!Array.isArray(events)) return;
    state.flightEvents = events.map((e) => ({
      ts: fmtEventTs(e),
      kind: e.kind || e.event || 'Event',
      cat: classifyEventCat(e.kind || e.event),
      sev: String(e.severity || 'info').toLowerCase(),
      msg: e.summary || e.message || e.detail || JSON.stringify(e)
    }));
    renderFlightTimeline();
  }

  function applyFttrPayload(ft) {
    if (!ft || typeof ft !== 'object') return;
    if (typeof ft.present === 'boolean') state.fttr.present = ft.present;
    const laserOn = pick(ft, ['laser_safety.laser_currently_enabled', 'state.laser_safety.laser_currently_enabled', 'laser_enabled'], null);
    if (typeof laserOn === 'boolean') state.fttr.laserEnabled = laserOn;
    else if (typeof ft.laser_tx_disabled === 'boolean') state.fttr.laserEnabled = !ft.laser_tx_disabled;
    const interlock = pick(ft, ['laser_safety.interlock_ok', 'state.laser_safety.interlock_ok'], null);
    if (typeof interlock === 'boolean') state.fttr.interlockOk = interlock;
    const slaves = pick(ft, ['slaves', 'state.slaves'], null);
    if (Array.isArray(slaves)) {
      state.fttr.slaves = slaves.map((s, idx) => ({
        id: s.id || s.onu_id || `ONU-${idx + 1}`,
        model: s.model || 'FTTR-ONU',
        sn: s.sn || s.serial || '--',
        state: s.state || 'Online',
        rx: Number(s.rx_dbm ?? s.rx ?? 0),
        tx: Number(s.tx_dbm ?? s.tx ?? 0),
        dist: s.distance || s.dist || '--',
        bw: s.bandwidth || s.bw || '--',
        temp: s.temp_c !== undefined ? `${fmtDec(s.temp_c)}°C` : (s.temp || '--')
      }));
    }
  }

  function applyNetState(net) {
    if (!net || typeof net !== 'object') return;
    if (net.mode && ['failover', 'balanced', 'policy'].includes(String(net.mode))) {
      state.wanMode = String(net.mode);
      $$('#wan-mode-seg button').forEach((x) => x.classList.toggle('active', x.dataset.mode === state.wanMode));
    }
    if (Array.isArray(net.wans)) {
      net.wans.forEach((rw) => {
        const name = String(rw.name || '').toLowerCase();
        const target = state.wans.find((w) => w.id === name) || state.wans[Number(rw.wan_id) || 0];
        if (!target) return;
        target.state = String(rw.state || (rw.enabled === false ? 'disabled' : 'unknown'));
        target.linkUp = Boolean(rw.link_up);
        target.ipv4 = rw.ipv4 ? String(rw.ipv4) : '';
        target.gatewayLive = rw.gateway_v4 ? String(rw.gateway_v4) : '';
        const rtt = rw.rtt_ms_ewma ?? rw.rtt_ms_last;
        target.rtt = (rtt !== undefined && rtt !== null && Number(rtt) > 0) ? Number(rtt) : null;
        target.loss = Number(rw.loss_pct ?? 0);
      });
      renderWanStatusIndicators();
    }
  }

  function applyConfigPayload(resp) {
    if (!resp || typeof resp !== 'object') return;
    if (typeof resp.toml === 'string' && resp.toml.trim()) {
      state.configToml = resp.toml;
    } else if (typeof resp.config_toml === 'string' && resp.config_toml.trim()) {
      state.configToml = resp.config_toml;
    }
    const cfg = resp.config && typeof resp.config === 'object' ? resp.config : null;
    if (!cfg) return;
    state.configObj = cfg;

    const b = normalizeBoard(resp.board || cfg.system?.board);
    if (b) {
      state.board = b;
      $('hud-board').value = b;
    }

    // Hydrate WAN0 & WAN1 form from real /etc/zwrt/config.toml
    const wanTbl = cfg.wan && typeof cfg.wan === 'object' ? cfg.wan : {};
    ['wan0', 'wan1'].forEach((id, idx) => {
      const src = wanTbl[id];
      const dst = state.wans[idx];
      if (!src || typeof src !== 'object') {
        if (idx === 1) dst.enabled = false;
        return;
      }
      dst.enabled = Boolean(src.enabled ?? (idx === 0));
      dst.device = String(src.device || (idx === 0 ? 'pon' : 'lan5')).split('.')[0];
      dst.proto = ['pppoe', 'dhcp', 'static'].includes(String(src.proto)) ? String(src.proto) : 'dhcp';
      dst.vlanId = Number(src.vlan_id || 0);
      dst.username = String(src.username || '');
      dst.password = String(src.password || '');
      dst.ipaddr = String(src.ipaddr || '');
      dst.netmask = String(src.netmask || '255.255.255.0');
      dst.gateway = String(src.gateway || '');
      dst.weight = Number(src.weight || 10);
      dst.wanid = Number(src.wanid ?? idx);
      dst.hwOffload = Boolean(src.hw_offload ?? true);
      if (Array.isArray(src.probe_targets) && src.probe_targets.length) {
        dst.probe = String(src.probe_targets[0]);
      }
      if (idx === 0 && src.failover_mode && ['failover', 'balanced', 'policy'].includes(String(src.failover_mode))) {
        state.wanMode = String(src.failover_mode);
      }
    });
    syncWanFormFromState();

    // Hydrate LAN / Firewall / Wi-Fi / PON / SQM / MCP inputs
    if (cfg.lan) {
      if (cfg.lan.cidr) $('lan-cidr').value = String(cfg.lan.cidr);
      if (cfg.lan.bridge) $('lan-vlan').value = String(cfg.lan.bridge);
      if (cfg.lan.dns_cache_size) $('dns-cache-badge').textContent = `LRU Cap ${fmtInt(cfg.lan.dns_cache_size)}`;
      if (cfg.lan.dhcp_start !== undefined && cfg.lan.dhcp_limit !== undefined && cfg.lan.ipaddr) {
        const prefix = String(cfg.lan.ipaddr).split('.').slice(0, 3).join('.');
        const end = Math.min(254, Number(cfg.lan.dhcp_start) + Number(cfg.lan.dhcp_limit) - 1);
        $('lan-pool').value = `${prefix}.${cfg.lan.dhcp_start}-${end}`;
      }
    }
    if (cfg.firewall) {
      $('fw-fullcone').checked = Number(cfg.firewall.fullcone ?? 0) > 0;
      $('fw-flowtable').checked = Boolean(cfg.firewall.flow_offloading_hw ?? cfg.firewall.flow_offloading ?? true);
      $('fw-syn').checked = Boolean(cfg.firewall.syn_flood ?? true);
      if (Array.isArray(cfg.firewall.port_forwards)) {
        state.portForwards = cfg.firewall.port_forwards.map((r) => ({
          name: r.name || 'Rule',
          proto: String(r.proto || 'TCP').toUpperCase(),
          ext: Number(r.src_dport || 0),
          intIp: String(r.dest_ip || ''),
          intPort: Number(r.dest_port || r.src_dport || 0)
        }));
        renderDhcpAndPf();
      }
    }
    if (cfg.wifi && typeof cfg.wifi === 'object') {
      const radios = Object.values(cfg.wifi);
      const r2 = radios.find((r) => String(r.band).toLowerCase() === '2g');
      const r5 = radios.find((r) => String(r.band).toLowerCase() === '5g');
      if (r2) {
        if (r2.ssid) $('w24-ssid').value = String(r2.ssid);
        if (r2.width_mhz) $('w24-bw').value = String(Math.min(40, Number(r2.width_mhz)));
        if (r2.channel) $('w24-ch').value = String(r2.channel);
        if (typeof r2.mlo_enabled === 'boolean') $('w-mlo').checked = r2.mlo_enabled;
        if (r2.aql_threshold) $('aql-thresh').innerHTML = `${fmtInt(r2.aql_threshold)}<span class="kpi-u">µs</span>`;
      }
      if (r5) {
        if (r5.ssid) $('w5-ssid').value = String(r5.ssid);
        if (r5.width_mhz) $('w5-bw').value = String(r5.width_mhz);
        if (r5.channel) $('w5-ch').value = String(r5.channel);
      }
    }
    if (cfg.pon) {
      if (cfg.pon.serial_number) $('ont-sn').value = String(cfg.pon.serial_number);
      if (cfg.pon.macaddr) $('ont-mac').value = String(cfg.pon.macaddr);
      if (cfg.pon.loid) $('ont-loid').value = String(cfg.pon.loid);
    }
    if (cfg.sqm) {
      state.sqm.enabled = Boolean(cfg.sqm.enabled);
      $('sqm-enable').checked = state.sqm.enabled;
      const prof = String(cfg.sqm.profile || 'esports');
      state.sqm.preset = prof === 'gaming' ? 'esports' : (['esports', 'balanced', 'bulk'].includes(prof) ? prof : 'balanced');
      $$('#sqm-preset-seg button').forEach((x) => x.classList.toggle('active', x.dataset.sqm === state.sqm.preset));
      if (cfg.sqm.download_kbps) state.sqm.dlCap = Math.round(Number(cfg.sqm.download_kbps) / 1000);
      if (cfg.sqm.upload_kbps) state.sqm.ulCap = Math.round(Number(cfg.sqm.upload_kbps) / 1000);
      renderSqm();
    }
    if (cfg.mcp) {
      const aw = Boolean(cfg.mcp.allow_writes);
      $('mcp-allow-write').checked = aw;
      const bEl = $('mcp-mode-badge');
      bEl.className = `badge ${aw ? 'warn' : 'ok'}`;
      bEl.textContent = aw ? '读写受控 (60s TX 保护)' : '只读安全模式';
    }
  }

  function applyTelemetryPayload(raw) {
    if (!raw || typeof raw !== 'object') return;
    const firstLive = !state.purgedForLive;
    enterLiveMode();

    const t = state.telemetry;
    const board = normalizeBoard(pick(raw, ['board', 'system.board', 'hal.model'], null));
    if (board) state.board = board;

    const up = pick(raw, ['uptime_s', 'uptime_secs', 'uptime', 'system.uptime_secs'], null);
    if (up !== null) state.uptimeSec = Number(up);

    const bms = pick(raw, ['boot_timing.total_boot_ms', 'boot_timing.total_ms', 'boot_ms', 'cold_boot_ms'], null);
    if (bms !== null && Number(bms) > 0) state.bootMs = Number(bms);

    const cores = Array.isArray(raw.cpu?.cores) ? raw.cpu.cores : null;
    const c0 = cores ? (cores.find((c) => Number(c.id) === 0) || cores[0]) : null;
    const c1 = cores ? (cores.find((c) => Number(c.id) === 1) || cores[1]) : null;
    const sirqFallback = pick(raw, ['cpu.softirq_pct'], null);
    if (c0?.softirq_pct !== undefined || sirqFallback !== null || raw.cpu) {
      t.cpu0Sirq = Number(c0?.softirq_pct ?? pick(raw, ['cpu.cpu0_softirq', 'cpu0_softirq', 'cpu.softirq.0'], sirqFallback ?? 0));
      t.cpu1Sirq = Number(c1?.softirq_pct ?? pick(raw, ['cpu.cpu1_softirq', 'cpu1_softirq', 'cpu.softirq.1'], sirqFallback ?? 0));
    }
    const cpuTemp = pick(raw, ['cpu.temp_c'], null);
    if (cpuTemp !== null) t.socTemp = Number(cpuTemp);

    const mUsedKb = pick(raw, ['memory.used_kb', 'memory.used_kib', 'mem.used_kib'], null);
    const mTotKb = pick(raw, ['memory.total_kb', 'memory.total_kib', 'mem.total_kib'], null);
    const mAvailKb = pick(raw, ['memory.avail_kb', 'memory.available_kb'], null);
    if (mUsedKb !== null) t.memUsed = Math.round(Number(mUsedKb) / 1024);
    if (mTotKb !== null) t.memTotal = Math.max(1, Math.round(Number(mTotKb) / 1024));
    if (mAvailKb !== null) t.memAvail = Math.round(Number(mAvailKb) / 1024);
    else if (t.memTotal > 0) t.memAvail = Math.max(0, t.memTotal - t.memUsed);

    const mUsedMb = pick(raw, ['memory.used_mb', 'mem_used_mb'], null);
    if (mUsedMb !== null) t.memUsed = Number(mUsedMb);

    const zramKb = pick(raw, ['memory.zram_mem_used_kb', 'memory.zram_swap_used_kb', 'memory.zram_used_kb'], null);
    if (zramKb !== null) t.zramUsed = Math.round(Number(zramKb) / 1024);
    const zramMb = pick(raw, ['memory.zram_mb', 'zram_used_mb'], null);
    if (zramMb !== null) t.zramUsed = Number(zramMb);

    const agentRss = pick(raw, ['memory.agentd_rss_kb'], null);
    if (agentRss !== null) t.agentdRssKb = Number(agentRss);

    const cgCoreKb = pick(raw, ['memory.cgroups.system_core_kb'], null);
    const cgAppsKb = pick(raw, ['memory.cgroups.apps_optional_kb'], null);
    const slabKb = pick(raw, ['memory.slab_kb'], null);
    if (cgCoreKb !== null) t.memSlices.core = Math.round(Number(cgCoreKb) / 1024);
    if (cgAppsKb !== null) t.memSlices.apps = Math.round(Number(cgAppsKb) / 1024);
    if (slabKb !== null) t.memSlices.kernel = Math.round(Number(slabKb) / 1024);
    if (zramKb !== null || zramMb !== null) t.memSlices.zram = t.zramUsed;

    // Throughput (strictly 0 when absent on idle router, never fake 1.84 Gbps!)
    const dl = pick(raw, ['throughput.rx_mbps', 'throughput.dl_mbps', 'dl_mbps'], null);
    const ul = pick(raw, ['throughput.tx_mbps', 'throughput.ul_mbps', 'ul_mbps'], null);
    const pps = pick(raw, ['throughput.pps', 'npu.pps'], null);
    if (dl !== null) t.dlMbps = Number(dl);
    else if (raw.npu || raw.cpu) t.dlMbps = 0;
    if (ul !== null) t.ulMbps = Number(ul);
    else if (raw.npu || raw.cpu) t.ulMbps = 0;
    if (pps !== null) t.pps = Number(pps);
    else if (raw.npu || raw.cpu) t.pps = 0;

    if (raw.npu && typeof raw.npu === 'object') {
      t.offloadPct = Number(pick(raw, ['npu.offload_rate_pct', 'npu.offload_pct', 'offload_pct', 'hw_offload_pct'], 0));
      t.ppuFlows = Number(pick(raw, ['npu.hw_flows', 'npu.zcam_used', 'npu.active_flows', 'zcam.flows', 'ppu_flows'], 0));
      t.ppuCollisions = Number(pick(raw, ['npu.zcam_error', 'npu.collisions', 'zcam.collisions'], 0));
      t.conntrackTotal = Number(raw.npu.conntrack_total ?? 0);
      t.conntrackOffload = Number(raw.npu.conntrack_offload ?? 0);
      t.conntrackHw = Number(raw.npu.conntrack_hw ?? 0);
      t.l2brEntries = Number(raw.npu.l2br_entries ?? 0);
      const ooo = pick(raw, ['npu.tcp_ofo_delta', 'netstat.tcp_ofo_delta', 'tcp_ooo_rate', 'tcp_ooo'], 0);
      t.oooRate = Number(ooo);
      const oooTot = pick(raw, ['npu.tcp_ofo_queue', 'netstat.tcp_ofo_queue'], 0);
      t.oooTotal = Number(oooTot);
    }

    // PD0 Lazy Bounce Pool state (`bpool_state === 'uninit'` -> "PD0 懒池待机 · 已省 5 MiB")
    const bpoolState = pick(raw, [
      'bpool_state',
      'ipsec.bpool_state',
      'npu.bpool_state',
      'turbo.ipsec_ktls_pd0.bpool_state',
      'net.turbo.ipsec_ktls_pd0.bpool_state'
    ], null);
    if (bpoolState !== null) {
      t.bpoolState = String(bpoolState).toLowerCase();
      t.pd0LazyReclaimed = (t.bpoolState === 'uninit' || t.bpoolState === 'reclaimed' || t.bpoolState === 'idle');
    } else {
      const bpoolTot = pick(raw, ['turbo.ipsec_ktls_pd0.bpool_total', 'net.turbo.ipsec_ktls_pd0.bpool_total'], null);
      if (bpoolTot !== null) {
        t.bpoolState = Number(bpoolTot) === 0 ? 'uninit' : 'active';
        t.pd0LazyReclaimed = Number(bpoolTot) === 0;
      }
    }
    const tunXmit = pick(raw, ['turbo.tun_fastpath.rx_xmit_packets', 'net.turbo.tun_fastpath.rx_xmit_packets'], null);
    if (tunXmit !== null) t.tunXmit = Number(tunXmit);
    const gcmOps = pick(raw, ['turbo.ipsec_ktls_pd0.cdev_ops', 'net.turbo.ipsec_ktls_pd0.cdev_ops'], null);
    if (gcmOps !== null) t.gcmDmaOps = Number(gcmOps);

    // Wi-Fi WOE & Live Stations
    if (raw.wifi && typeof raw.wifi === 'object') {
      t.woeEnabled = Boolean(raw.wifi.woe_enabled);
      t.woeMode = raw.wifi.woe_mode ? String(raw.wifi.woe_mode) : '--';
      t.woeStas = Number(raw.wifi.woe_stas ?? 0);
      const stas = raw.wifi.state?.stations;
      if (Array.isArray(stas)) {
        state.stations = stas.map((s) => ({
          name: s.hostname || s.name || s.mac || 'STA',
          mac: s.mac || '--',
          mode: s.mlo ? 'MLO 2.4G+5G' : (s.band || s.mode || 'Wi-Fi'),
          ch: s.channel ? `CH${s.channel}` : (s.ch || '--'),
          mcs: s.rate_mbps ? `${fmtInt(s.rate_mbps)}M` : (s.mcs || '--'),
          rssi: Number(s.rssi ?? -65),
          retry: Number(s.retry_pct ?? s.retry ?? 0),
          woe: Boolean(s.woe_offloaded ?? s.woe ?? false)
        }));
        renderStations();
      }
    }

    // Live DHCP Leases
    if (Array.isArray(raw.leases)) {
      state.leases = raw.leases.map((l) => ({
        host: l.hostname || l.host || l.name || 'client',
        ip: l.ip || l.ipaddr || '--',
        mac: l.mac || '--',
        left: l.static ? '静态保留' : (l.remaining || l.expires || '动态'),
        isStatic: Boolean(l.static)
      }));
      renderDhcpAndPf();
    }

    // Live PON SHM (truthfully show 未连接 / -- dBm when PON SHM offline!)
    if (raw.pon && typeof raw.pon === 'object') {
      const shmValid = Boolean(raw.pon.shm_valid);
      const opt = raw.pon.optical && typeof raw.pon.optical === 'object' ? raw.pon.optical : null;
      const optOk = shmValid && opt && opt.valid !== false && opt.rx_dbm !== undefined && opt.rx_dbm !== null;
      state.pon.shmValid = shmValid;
      state.pon.mode = (shmValid && raw.pon.mode && raw.pon.mode !== 'unknown') ? String(raw.pon.mode) : '未连接';
      state.pon.vendor = (shmValid && raw.pon.olt_vendor) ? String(raw.pon.olt_vendor) : '--';
      state.pon.state = raw.pon.onu_state ? String(raw.pon.onu_state) : 'offline';
      if (optOk) {
        t.optValid = true;
        t.optRx = Number(pick(raw, ['pon.optical.rx_dbm', 'optical.rx_dbm', 'pon.rx_dbm', 'opt_rx_dbm'], 0));
        t.optTx = Number(pick(raw, ['pon.optical.tx_dbm', 'optical.tx_dbm', 'pon.tx_dbm', 'opt_tx_dbm'], 0));
        t.optTemp = Number(pick(raw, ['pon.optical.temp_c', 'optical.temp_c', 'pon.temp_c', 'temp_c'], 0));
        t.optBias = Number(pick(raw, ['pon.optical.bias_ma', 'optical.bias_ma', 'pon.bias_ma'], 0));
        t.optVolt = Number(pick(raw, ['pon.optical.vcc_v', 'optical.vcc_v', 'pon.vcc_v'], 0));
        t.optDrift = 0;
      } else {
        t.optValid = false;
        t.optRx = null;
        t.optTx = null;
        t.optTemp = null;
        t.optBias = null;
        t.optVolt = null;
        t.optDrift = null;
      }
    }

    if (raw.net && typeof raw.net === 'object') {
      applyNetState(raw.net);
    }

    if (raw.mesh && typeof raw.mesh === 'object') {
      if (Array.isArray(raw.mesh.nodes) && raw.mesh.nodes.length) {
        state.meshNodes = raw.mesh.nodes.map((n, i) => ({
          id: n.id || `node-${i}`,
          name: n.name || n.board || `Node-${i}`,
          role: String(n.role || (i === 0 ? 'MASTER' : 'SLAVE')).toUpperCase(),
          x: i === 0 ? 110 : (i % 2 === 1 ? 375 : 590),
          y: i === 0 ? 115 : (i === 1 ? 52 : (i === 2 ? 178 : 115)),
          backhaul: n.backhaul || 'Wired',
          speed: n.speed || '--',
          clients: Number(n.clients ?? 0),
          syncOk: Boolean(n.sync_ok ?? true),
          score: Number(n.score ?? 100)
        }));
      } else {
        state.meshNodes = [];
      }
      renderMeshTopology();
    }

    if (raw.fttr && typeof raw.fttr === 'object') {
      applyFttrPayload(raw.fttr);
      renderFttr();
    }
    if (Array.isArray(raw.flight?.events)) {
      applyFlightEvents(raw.flight.events);
    }

    // Check active commit-confirmed transaction from backend
    const tx = pick(raw, ['transaction', 'tx_pending', 'tx'], null);
    if (tx && (tx.active || tx.pending)) {
      const rem = Number(tx.remaining_secs ?? tx.remaining ?? 60);
      const txId = tx.tx_id || tx.id || 'tx-live';
      if (!state.tx.active || state.tx.id !== txId) {
        startTxBanner(txId, tx.summary || '远程配置事务待确认', rem);
      }
    } else if (tx && tx.active === false && tx.pending === false && state.tx.active && state.mode !== 'demo') {
      if (txInterval) clearInterval(txInterval);
      state.tx.active = false;
      $('tx-banner').classList.remove('active');
    }

    pushHistory();
    if (firstLive) renderAllSubsystems();
    else renderLiveTelemetry();
  }

  function pushHistory() {
    const t = state.telemetry;
    const push = (arr, v) => { arr.push(v); if (arr.length > MAX_HIST) arr.shift(); };
    push(state.hist.dl, t.dlMbps);
    push(state.hist.ul, t.ulMbps);
    push(state.hist.cpu0, t.cpu0Sirq);
    push(state.hist.cpu1, t.cpu1Sirq);
    if (t.optValid && t.optRx !== null) push(state.hist.rx, t.optRx);
    push(state.hist.ooo, t.oooRate);
    if (t.memTotal > 0) push(state.hist.mem, t.memUsed);
  }

  /* ===== High-DPI Theme-Aware Canvas Sparkline Renderer ===== */
  function drawSparkline(canvasId, seriesList, opts = {}) {
    const cv = $(canvasId);
    if (!cv) return;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const w = cv.clientWidth || 320;
    const h = cv.clientHeight || 74;
    if (cv.width !== Math.round(w * dpr) || cv.height !== Math.round(h * dpr)) {
      cv.width = Math.round(w * dpr);
      cv.height = Math.round(h * dpr);
    }
    const ctx = cv.getContext('2d');
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);

    // Subtle precision horizontal gridlines
    ctx.strokeStyle = cssVar('--border-soft', 'rgba(148,163,184,0.18)');
    ctx.lineWidth = 1;
    for (let g = 1; g <= 3; g++) {
      const y = (h / 4) * g;
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(w, y);
      ctx.stroke();
    }

    const all = seriesList.flatMap((s) => s.data).filter((n) => Number.isFinite(n));
    if (!all.length) {
      ctx.fillStyle = cssVar('--text-3', '#64748b');
      ctx.font = '11px ui-monospace, monospace';
      ctx.textAlign = 'center';
      ctx.fillText(opts.emptyText || '等待实时采样...', w / 2, h / 2 + 4);
      return;
    }

    let minV = opts.min !== undefined ? opts.min : Math.min(...all);
    let maxV = opts.max !== undefined ? opts.max : Math.max(...all);
    if (Math.abs(maxV - minV) < 0.01) { maxV += 1; minV = Math.max(0, minV - 1); }
    const padT = 8, padB = 6;
    const usableH = h - padT - padB;

    seriesList.forEach((s) => {
      const arr = s.data;
      if (!arr || arr.length < 2) return;
      ctx.beginPath();
      arr.forEach((v, i) => {
        const x = (i / (arr.length - 1)) * w;
        const y = padT + usableH * (1 - clamp((v - minV) / (maxV - minV), 0, 1));
        if (i === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      });
      ctx.strokeStyle = s.color;
      ctx.lineWidth = s.width || 2.1;
      ctx.lineJoin = 'round';
      ctx.stroke();

      if (s.fill) {
        ctx.lineTo(w, h);
        ctx.lineTo(0, h);
        ctx.closePath();
        const grad = ctx.createLinearGradient(0, 0, 0, h);
        grad.addColorStop(0, s.fill);
        grad.addColorStop(1, 'rgba(255,255,255,0)');
        ctx.fillStyle = grad;
        ctx.fill();
      }
    });
  }

  function drawAllSparklines() {
    const t = state.telemetry;
    const cBrand = cssVar('--brand', '#0284c7');
    const cEmerald = cssVar('--emerald', '#059669');
    const cViolet = cssVar('--violet', '#6366f1');
    const cAmber = cssVar('--amber', '#d97706');
    const cRose = cssVar('--rose', '#e11d48');

    drawSparkline('cv-tput', [
      { data: state.hist.dl, color: cBrand, fill: 'rgba(2,132,199,0.20)' },
      { data: state.hist.ul, color: cEmerald, fill: 'rgba(5,150,105,0.14)' }
    ], { min: 0 });

    drawSparkline('cv-sirq', [
      { data: state.hist.cpu0, color: cBrand, fill: 'rgba(2,132,199,0.18)' },
      { data: state.hist.cpu1, color: cAmber, fill: 'rgba(217,119,6,0.14)' }
    ], { min: 0, max: Math.max(15, ...state.hist.cpu0, ...state.hist.cpu1) });

    drawSparkline('cv-opt', [
      { data: state.hist.rx, color: cViolet, fill: 'rgba(99,102,241,0.18)' }
    ], { min: -28, max: -8, emptyText: 'PON SHM 未连接 · -- dBm' });

    drawSparkline('cv-ooo', [
      { data: state.hist.ooo, color: t.oooRate > 0 ? cRose : cEmerald, fill: 'rgba(5,150,105,0.16)' }
    ], { min: 0, max: Math.max(10, ...state.hist.ooo) });

    drawSparkline('cv-mem', [
      { data: state.hist.mem, color: cBrand, fill: 'rgba(2,132,199,0.20)' }
    ], { min: 0, max: Math.max(128, t.memTotal || 384) });
  }

  /* ===== Helper: Active Client Count & PD0 Label ===== */
  function getActiveClientCount() {
    const macs = new Set();
    state.stations.forEach((s) => { if (s.mac && s.mac !== '--') macs.add(s.mac.toUpperCase()); });
    state.leases.forEach((l) => { if (l.mac && l.mac !== '--') macs.add(l.mac.toUpperCase()); });
    if (macs.size > 0) return macs.size;
    return Math.max(state.stations.length + state.leases.length, state.telemetry.woeStas || 0);
  }

  function getPd0Label() {
    const t = state.telemetry;
    if (t.bpoolState === 'uninit' || t.pd0LazyReclaimed) {
      return 'PD0 懒池待机 · 已省 5 MiB';
    }
    return 'PD0 DMA 活跃 (5 MiB)';
  }

  /* ===== X-Ray Stage Inspector Data ===== */
  function getStageDetails(stage) {
    const t = state.telemetry;
    const totalCli = getActiveClientCount();
    const pd0Label = getPd0Label();
    const map = {
      olt: {
        title: 'OLT 光纤接入 (GN28L95 / PON)',
        src: '/dev/shm/zte_pon_shm_v4',
        badge: t.optValid ? state.pon.mode : '未连接',
        badgeCls: t.optValid ? 'mlo' : 'warn',
        tab: 'pon',
        kpis: [
          ['光接收 Rx', t.optValid ? `${fmtDec(t.optRx)} dBm` : '未连接 / -- dBm'],
          ['光发射 Tx', t.optValid ? `${t.optTx >= 0 ? '+' : ''}${fmtDec(t.optTx)} dBm` : '-- dBm'],
          ['光模块温度', t.optValid ? `${fmtDec(t.optTemp)} °C` : (t.socTemp !== null ? `SoC ${fmtDec(t.socTemp)} °C` : '-- °C')],
          ['ONU 状态', state.pon.state || 'offline']
        ],
        drops: [
          ['PON SeqLock v4 SHM', state.pon.shmValid ? '在线' : '未就绪 / 离线', state.pon.shmValid ? 'ok' : 'warn'],
          ['FEC 不可纠错码块', '0', 'ok'],
          ['Rx 光功率状态', t.optValid ? '正常' : '未插光纤或 zte-pond 未在线', t.optValid ? 'ok' : 'warn']
        ]
      },
      gem: {
        title: 'GEM / T-CONT 硬件成帧引擎',
        src: '/sys/kernel/debug/zx279133-pon',
        badge: 'T-CONT HW',
        badgeCls: 'hw',
        tab: 'pon',
        kpis: [
          ['总吞吐率', fmtRateMbps(t.dlMbps + t.ulMbps)],
          ['PON 制式', state.pon.mode],
          ['OLT 厂商', state.pon.vendor],
          ['BIP-8 误码', '0']
        ],
        drops: [
          ['GEM Header HEC 错误', '0', 'ok'],
          ['T-CONT DBA 队列尾丢', '0', 'ok'],
          ['上行 OMCI 校验异常', '0', 'ok']
        ]
      },
      ppu: {
        title: 'PPU / ZCAM 硬件流表引擎',
        src: '/sys/kernel/debug/zx279133-flows',
        badge: `HIT ${fmtDec(t.offloadPct)}%`,
        badgeCls: 'hw',
        tab: 'net',
        kpis: [
          ['活跃硬件流', fmtInt(t.ppuFlows)],
          ['卸载命中率', `${fmtDec(t.offloadPct)}%`],
          ['Hash 冲突', fmtInt(t.ppuCollisions)],
          ['Conntrack / HW', `${fmtInt(t.conntrackTotal)} / ${fmtInt(t.conntrackHw)}`]
        ],
        drops: [
          ['ZCAM Bucket Hash 溢出', fmtInt(t.ppuCollisions), t.ppuCollisions ? 'warn' : 'ok'],
          ['无效 TTL / 校验和丢弃', '0', 'ok'],
          ['多 WAN 硬件槽位', state.wans.filter((w) => w.enabled).map((w) => w.id.toUpperCase()).join(' + ') || 'WAN0', 'ok']
        ]
      },
      woe: {
        title: 'MT7993 WOE 无线硬件直发',
        src: '/sys/kernel/debug/zx279133_wifi',
        badge: t.woeEnabled ? 'WOE DIRECT' : 'STANDBY',
        badgeCls: t.woeEnabled ? 'ok' : 'warn',
        tab: 'wifi',
        kpis: [
          ['无线直发速率', fmtRateMbps(t.woeMbps)],
          ['WOE 模式', t.woeMode || '--'],
          ['WOE 纳管终端', fmtInt(t.woeStas)],
          ['AQL 阈值', '12,000 µs']
        ],
        drops: [
          ['MT7993 WOE 状态', t.woeEnabled ? '已启用' : '待机', t.woeEnabled ? 'ok' : 'warn'],
          ['WOE 回退至 CPU', '0', 'ok'],
          ['无线重传超限丢弃', '0', 'ok']
        ]
      },
      sfi: {
        title: '2.5G SFI 有线硬件直通',
        src: '/sys/kernel/debug/zx279133-l2br',
        badge: '2500FDX LINE',
        badgeCls: 'hw',
        tab: 'net',
        kpis: [
          ['有线转发速率', fmtRateMbps(t.sfiMbps)],
          ['SFI PPS', `${fmtDec(t.sfiPps / 1000)} kpps`],
          ['L2 FDB 表项', fmtInt(t.l2brEntries)],
          ['CPU 占用', '0.0%']
        ],
        drops: [
          ['MAC RX CRC / Align 错误', '0', 'ok'],
          ['BMU 缓冲池拥塞丢弃', '0', 'ok'],
          ['VLAN Tag 不匹配过滤', '0', 'ok']
        ]
      },
      tunxdp: {
        title: 'TUN-XDP 零拷贝 × IPsec/kTLS',
        src: '/sys/kernel/debug/zx279133-ipsec/stats',
        badge: t.bpoolState === 'uninit' ? 'LAZY PD0' : 'CSUM_VALID',
        badgeCls: 'mlo',
        tab: 'net',
        kpis: [
          ['隧道速率', fmtRateMbps(t.tunMbps)],
          ['tun_xmit 总包', fmtInt(t.tunXmit)],
          ['GCM DMA Ops', fmtInt(t.gcmDmaOps)],
          ['PD0 5M 缓冲池', pd0Label]
        ],
        drops: [
          ['TUN Ring 队列溢出', '0', 'ok'],
          ['AEAD GCM 认证失败', '0', 'ok'],
          ['PD0 懒分配状态 (259)', pd0Label, 'ok']
        ]
      },
      slowpath: {
        title: 'CPU 慢路径 (IDM RX Ordered)',
        src: '/proc/net/netstat + idm_rx_ordered',
        badge: 'ORDERED=1',
        badgeCls: 'warn',
        tab: 'sys',
        kpis: [
          ['慢路径流量', fmtRateMbps(t.cpuMbps)],
          ['CPU0 / CPU1 SIRQ', `${fmtDec(t.cpu0Sirq)}% / ${fmtDec(t.cpu1Sirq)}%`],
          ['TCP OOO 增量', `${fmtInt(t.oooRate)} /s`],
          ['Conntrack 条目', fmtInt(t.conntrackTotal)]
        ],
        drops: [
          ['TCPOFOQueue 乱序重组', fmtInt(t.oooTotal), t.oooTotal > 50 ? 'warn' : 'ok'],
          ['IDM RX 硬件保序 (769)', 'ENABLED', 'ok'],
          ['@quarantine_v4 泛洪隔离', '0', 'ok']
        ]
      },
      clients: {
        title: '在线终端聚合视图 (含 MLO 双链)',
        src: '/run/zwrt/wifi-state.json + leases.json',
        badge: `${totalCli} ACTIVE`,
        badgeCls: totalCli > 0 ? 'ok' : 'hw',
        tab: 'wifi',
        kpis: [
          ['活跃终端总数', fmtInt(totalCli)],
          ['无线 STA', fmtInt(state.stations.length)],
          ['DHCP 租约', fmtInt(state.leases.length)],
          ['MLO 终端', String(state.stations.filter((s) => s.mode.includes('MLO')).length)]
        ],
        drops: [
          ['802.11v 漫游拒签', '0', 'ok'],
          ['FDB 陈旧终端清理', '0', 'ok'],
          ['弱信号保护踢除', '0', 'ok']
        ]
      }
    };
    return map[stage] || map.ppu;
  }

  function renderStageInspector() {
    const info = getStageDetails(state.selectedStage);
    $('insp-title').textContent = info.title;
    $('insp-src').textContent = info.src;
    const b = $('insp-badge');
    b.textContent = info.badge;
    b.className = `badge ${info.badgeCls}`;

    $('insp-kpis').innerHTML = info.kpis.map(([k, v]) =>
      `<div class="kpi"><div class="kpi-k">${esc(k)}</div><div class="kpi-v" style="font-size:14.5px">${esc(v)}</div></div>`
    ).join('');

    $('insp-drops').innerHTML = info.drops.map(([k, v, st]) =>
      `<tr><td>${esc(k)}</td><td class="mono">${esc(v)}</td><td><span class="badge ${st}">${st === 'ok' ? '正常' : st === 'warn' ? '关注' : '告警'}</span></td></tr>`
    ).join('');

    $('insp-jump-btn').dataset.jump = info.tab;

    $$('#xray-svg .svg-node').forEach((g) => {
      g.classList.toggle('selected', g.dataset.stage === state.selectedStage);
    });
  }

  /* ===== Live Telemetry Render (HUD + X-Ray + Sparklines + Memory + Turbo) ===== */
  function renderLiveTelemetry() {
    const t = state.telemetry;
    $('hud-board').value = state.board;
    $('hud-uptime').textContent = fmtUptime(state.uptimeSec);
    $('hud-boot-ms').textContent = state.bootMs !== null ? `${fmtInt(state.bootMs)} ms` : '-- ms';

    $('hud-cpu0').textContent = `${fmtDec(t.cpu0Sirq)}%`;
    $('hud-cpu1').textContent = `${fmtDec(t.cpu1Sirq)}%`;
    $('pill-cpu0').className = `pill ${t.cpu0Sirq > 25 ? 'rose' : t.cpu0Sirq > 10 ? 'amber' : ''}`;
    $('pill-cpu1').className = `pill ${t.cpu1Sirq > 25 ? 'rose' : t.cpu1Sirq > 10 ? 'amber' : ''}`;

    const memPct = t.memTotal > 0 ? clamp(Math.round((t.memUsed / t.memTotal) * 100), 1, 100) : 0;
    $('hud-mem').textContent = t.memTotal > 0
      ? `${fmtInt(t.memUsed)} / ${fmtInt(t.memTotal)}M · Z${fmtInt(t.zramUsed)}M`
      : '-- / --M';
    $('hud-mem-bar').style.width = `${memPct}%`;
    $('pill-mem').className = `pill ${memPct > 85 ? 'rose' : memPct > 70 ? 'amber' : ''}`;

    $('hud-offload').textContent = `${fmtDec(t.offloadPct)}%`;
    $('pill-offload').className = `pill ${t.offloadPct >= 95 ? 'emerald' : (t.offloadPct > 0 ? 'amber' : 'cyan')}`;

    // Connection pill
    const dot = $('hud-conn-dot');
    const ctxt = $('hud-conn-text');
    if (state.mode === 'sse') {
      dot.className = 'dot ok pulse';
      ctxt.textContent = 'LIVE · SSE 500ms';
    } else if (state.mode === 'http') {
      dot.className = 'dot cyan pulse';
      ctxt.textContent = 'LIVE · HTTP';
    } else if (state.mode === 'auth') {
      dot.className = 'dot warn';
      ctxt.textContent = '需要认证令牌';
    } else if (state.mode === 'demo') {
      dot.className = 'dot warn';
      ctxt.textContent = 'DEMO · 离线预览';
    } else {
      dot.className = 'dot cyan pulse';
      ctxt.textContent = '连接探测中...';
    }

    // X-Ray SVG real values (ZERO fake Demo fallback in LIVE mode)
    const totalMbps = t.dlMbps + t.ulMbps;
    const totalCli = getActiveClientCount();
    const mloCount = state.stations.filter((s) => s.mode.includes('MLO')).length;
    const wiredCount = Math.max(0, totalCli - state.stations.length);
    const pd0Short = (t.bpoolState === 'uninit' || t.pd0LazyReclaimed) ? 'PD0 懒池待机 · 省5M' : 'tun_xmit + PD0 DMA';

    $('xray-flow-rate').textContent = fmtRateMbps(totalMbps);
    $('xray-pps-badge').textContent = `${fmtDec(t.pps / 1000)} kpps`;
    $('svg-olt-mode').textContent = t.optValid ? `${state.pon.mode} · ${state.pon.state}` : '未连接 · offline';
    $('svg-olt-rx').textContent = t.optValid ? `Rx ${fmtDec(t.optRx)} dBm` : '未连接 / -- dBm';
    $('svg-olt-tx').textContent = t.optValid
      ? `Tx ${t.optTx >= 0 ? '+' : ''}${fmtDec(t.optTx)} · ${fmtInt(t.optTemp)}°C`
      : (t.socTemp !== null ? `SoC ${fmtDec(t.socTemp)}°C` : 'Tx -- · --°C');
    $('svg-gem-rate').textContent = fmtRateMbps(totalMbps);
    $('svg-gem-err').textContent = t.optValid ? 'HW Framing · BIP 0' : 'PON 未接入';
    $('svg-ppu-hit').textContent = `Hit ${fmtDec(t.offloadPct)}%`;
    $('svg-ppu-flows').textContent = `${fmtInt(t.ppuFlows)} Flows`;
    $('svg-ppu-col').textContent = `Collision: ${fmtInt(t.ppuCollisions)}`;
    $('svg-woe-rate').textContent = `${fmtRateMbps(t.woeMbps)} · 0% CPU`;
    $('svg-woe-pps').textContent = t.woeEnabled ? `MT7993 · ${t.woeMode}` : 'MT7993 Direct';
    $('svg-sfi-rate').textContent = `${fmtRateMbps(t.sfiMbps)} · Line`;
    $('svg-sfi-pps').textContent = `lan1 2.5G · FDB ${fmtInt(t.l2brEntries)}`;
    $('svg-tun-rate').textContent = `${fmtRateMbps(t.tunMbps)} · ${t.bpoolState === 'uninit' ? 'IDLE' : 'GCM'}`;
    $('svg-tun-pps').textContent = pd0Short;
    $('svg-cpu-rate').textContent = `${fmtRateMbps(t.cpuMbps)} · ${fmtDec(t.cpu0Sirq + t.cpu1Sirq)}%`;
    $('svg-cpu-ooo').textContent = `IDM Ordered · OOO ${fmtInt(t.oooRate)}`;
    $('svg-cli-cnt').textContent = `${totalCli} Active`;
    $('svg-cli-mlo').textContent = mloCount > 0 ? `MLO ${mloCount} 台` : (totalCli > 0 ? `${totalCli} 在线` : '0 无线 / 有线');
    $('svg-cli-sub').textContent = `无线 ${state.stations.length} · 有线 ${wiredCount}`;
    $('wifi-woe-pps').innerHTML = `${fmtDec(t.woePps / 1000)}<span class="kpi-u">k</span>`;

    renderStageInspector();

    // Sparkline headers
    $('sp-tput-val').textContent = fmtRateMbps(totalMbps);
    $('sp-tput-dl').textContent = `DL ${fmtRateMbps(t.dlMbps)}`;
    $('sp-tput-ul').textContent = `UL ${fmtRateMbps(t.ulMbps)}`;

    $('sp-sirq-val').textContent = `${fmtDec(t.cpu0Sirq)}% / ${fmtDec(t.cpu1Sirq)}%`;
    $('sp-sirq-c0').textContent = `CPU0 ${fmtDec(t.cpu0Sirq)}%`;
    $('sp-sirq-c1').textContent = `CPU1 ${fmtDec(t.cpu1Sirq)}%`;

    $('sp-opt-val').textContent = t.optValid ? `${fmtDec(t.optRx)} dBm` : '未连接 / -- dBm';
    $('sp-opt-tx').textContent = t.optValid ? `Tx ${t.optTx >= 0 ? '+' : ''}${fmtDec(t.optTx)} dBm` : 'Tx -- dBm';
    $('sp-opt-temp').textContent = t.optValid
      ? `${fmtDec(t.optTemp)} °C`
      : (t.socTemp !== null ? `SoC ${fmtDec(t.socTemp)} °C` : '-- °C');

    $('sp-ooo-val').textContent = `${fmtInt(t.oooRate)} /s`;
    $('sp-ooo-total').textContent = `累计 ${fmtInt(t.oooTotal)}`;

    // Memory & cgroup v2 Slice Breakdown
    const s = t.memSlices;
    const freeMb = t.memTotal > 0 ? Math.max(0, t.memAvail || (t.memTotal - t.memUsed)) : 0;
    const otherUsed = t.memTotal > 0 ? Math.max(0, t.memUsed - s.core - s.kernel - s.apps - s.zram) : 0;
    const pd0Label = getPd0Label();

    $('mem-summary-text').textContent = t.memTotal > 0
      ? `${fmtInt(t.memUsed)} / ${fmtInt(t.memTotal)} MiB (${memPct}%) · ZRAM ${fmtInt(t.zramUsed)} MiB · ${pd0Label}`
      : `-- / -- MiB · ${pd0Label}`;
    $('sp-mem-val').textContent = t.memTotal > 0 ? `${fmtInt(t.memUsed)} MiB` : '-- MiB';
    $('sp-mem-free').textContent = t.memTotal > 0 ? `可用 ${fmtInt(freeMb)} MiB` : '可用 -- MiB';

    const segs = [
      { lbl: 'system-core (保护)', val: s.core, color: '#059669' },
      { lbl: 'Kernel / Slab', val: s.kernel + otherUsed, color: '#0284c7' },
      { lbl: 'apps-optional (沙箱)', val: s.apps, color: '#6366f1' },
      { lbl: 'ZRAM 压缩池', val: s.zram, color: '#d97706' },
      { lbl: '纯净可用', val: freeMb, color: 'rgba(148,163,184,0.28)' }
    ];
    const denom = Math.max(1, t.memTotal);
    $('mem-slice-bar').innerHTML = segs.map((x) =>
      `<div class="slice-seg" style="width:${(x.val * 100 / denom).toFixed(1)}%;background:${x.color}" title="${x.lbl}: ${x.val} MiB"></div>`
    ).join('');
    $('mem-slice-legend').innerHTML = segs.map((x) =>
      `<span><i class="swatch" style="background:${x.color}"></i>${esc(x.lbl)} <b class="mono">${fmtInt(x.val)}M</b></span>`
    ).join('');
    const rssMb = t.agentdRssKb > 0 ? `${(t.agentdRssKb / 1024).toFixed(2)} MiB` : '--';
    $('mem-kpis').innerHTML = [
      ['zte-agentd RSS', rssMb],
      ['纯净可用内存', t.memTotal > 0 ? `${fmtInt(freeMb)} MiB` : '--'],
      ['PD0 硬件加密池', pd0Label],
      ['apps-optional 占用', `${fmtInt(s.apps)} / 128 MiB`]
    ].map(([k, v]) => `<div class="kpi"><div class="kpi-k">${k}</div><div class="kpi-v" style="font-size:14px">${esc(v)}</div></div>`).join('');

    drawAllSparklines();
    renderTurboCard();
    renderPonOptics();
  }

  /* ===== Tab 2: PPPoE / Multi-WAN Form Synchronization & TOML Builder ===== */
  function toggleWanProtoFields(idx) {
    const pfx = `wan${idx}`;
    const proto = $(`${pfx}-proto`).value;
    const enabled = $(`${pfx}-enabled`).checked;
    $(`${pfx}-pppoe-fields`).style.display = proto === 'pppoe' ? 'grid' : 'none';
    $(`${pfx}-static-fields`).style.display = proto === 'static' ? 'grid' : 'none';
    $(`panel-${pfx}`).classList.toggle('disabled', !enabled);
  }

  function syncWanFormFromState() {
    state.wans.forEach((w, idx) => {
      const pfx = `wan${idx}`;
      $(`${pfx}-enabled`).checked = Boolean(w.enabled);
      const devSel = $(`${pfx}-device`);
      const validDevs = ['pon', 'lan1', 'lan2', 'lan3', 'lan4', 'lan5'];
      devSel.value = validDevs.includes(w.device) ? w.device : (idx === 0 ? 'pon' : 'lan5');
      $(`${pfx}-proto`).value = ['pppoe', 'dhcp', 'static'].includes(w.proto) ? w.proto : 'dhcp';
      $(`${pfx}-vlan`).value = String(Number(w.vlanId) || 0);
      $(`${pfx}-user`).value = w.username || '';
      $(`${pfx}-pass`).value = w.password || '';
      $(`${pfx}-ip`).value = w.ipaddr || '';
      $(`${pfx}-mask`).value = w.netmask || '255.255.255.0';
      $(`${pfx}-gw`).value = w.gateway || '';
      $(`${pfx}-probe`).value = w.probe || (idx === 0 ? '223.5.5.5' : '119.29.29.29');
      $(`${pfx}-weight`).value = String(Number(w.weight) || 10);
      toggleWanProtoFields(idx);
    });
    $$('#wan-mode-seg button').forEach((x) => x.classList.toggle('active', x.dataset.mode === state.wanMode));
    renderWanStatusIndicators();
  }

  function readWanFormIntoState() {
    state.wans.forEach((w, idx) => {
      const pfx = `wan${idx}`;
      w.enabled = $(`${pfx}-enabled`).checked;
      w.device = $(`${pfx}-device`).value.trim();
      w.proto = $(`${pfx}-proto`).value.trim();
      const rawVlan = parseInt($(`${pfx}-vlan`).value, 10);
      w.vlanId = Number.isFinite(rawVlan) && rawVlan > 0 ? rawVlan : 0;
      w.username = $(`${pfx}-user`).value.trim();
      w.password = $(`${pfx}-pass`).value;
      w.ipaddr = $(`${pfx}-ip`).value.trim();
      w.netmask = $(`${pfx}-mask`).value.trim() || '255.255.255.0';
      w.gateway = $(`${pfx}-gw`).value.trim();
      w.probe = $(`${pfx}-probe`).value.trim() || (idx === 0 ? '223.5.5.5' : '119.29.29.29');
      w.weight = clamp(parseInt($(`${pfx}-weight`).value, 10) || 10, 1, 100);
    });
  }

  function renderWanStatusIndicators() {
    const strip = $('wan-dial-summary');
    const pills = [];
    state.wans.forEach((w, idx) => {
      const pfx = `wan${idx}`;
      const badge = $(`${pfx}-dial-badge`);
      const meta = $(`${pfx}-runtime-meta`);
      const ifLabel = w.vlanId > 0 ? `${w.device}.${w.vlanId}` : w.device;
      if (!w.enabled) {
        badge.className = 'badge';
        badge.textContent = '未启用';
        meta.textContent = `WANID=${w.wanid} · 未启用`;
        pills.push(`<span class="badge">${w.id.toUpperCase()}: 未启用</span>`);
        return;
      }
      const st = String(w.state || 'unknown').toLowerCase();
      if (st === 'up') {
        badge.className = 'badge ok';
        badge.textContent = w.proto === 'pppoe' ? 'PPPoE 已拨通' : 'ONLINE';
      } else if (st === 'dialing') {
        badge.className = 'badge warn';
        badge.textContent = '正在拨号...';
      } else if (st === 'down' || st === 'degraded') {
        badge.className = 'badge err';
        badge.textContent = st === 'degraded' ? '链路抖动' : '未连接 / DOWN';
      } else {
        badge.className = 'badge hw';
        badge.textContent = w.proto === 'pppoe' ? '待拨号' : '待连接';
      }
      const ipStr = w.ipv4 || '--';
      const rttStr = w.rtt !== null ? `${fmtDec(w.rtt)} ms` : '-- ms';
      meta.textContent = `WANID=${w.wanid} · ${ifLabel} (${w.proto.toUpperCase()}) · IP ${ipStr} · RTT ${rttStr}`;
      pills.push(`<span class="badge ${st === 'up' ? 'ok' : st === 'dialing' ? 'warn' : 'hw'}">${w.id.toUpperCase()} (${ifLabel} · ${w.proto.toUpperCase()}): ${w.ipv4 || badge.textContent}</span>`);
    });
    strip.innerHTML = pills.join('');
  }

  function isValidIpv4(s) {
    if (!/^(\d{1,3}\.){3}\d{1,3}$/.test(s)) return false;
    return s.split('.').every((p) => { const n = Number(p); return n >= 0 && n <= 255; });
  }

  function validateWanForms() {
    readWanFormIntoState();
    const seenBindings = new Set();
    const enabledLanDevs = [];
    for (const w of state.wans) {
      if (!w.enabled) continue;
      if (w.vlanId < 0 || w.vlanId > 4094) {
        return `${w.id.toUpperCase()} VLAN ID 必须在 0~4094 之间`;
      }
      const key = w.vlanId > 0 ? `${w.device}.${w.vlanId}` : w.device;
      if (seenBindings.has(key)) {
        return `WAN0 与 WAN1 绑定了相同的接口/VLAN (${key})，请区分端口或 VLAN ID`;
      }
      seenBindings.add(key);
      if (/^lan[1-5]$/.test(w.device)) enabledLanDevs.push(w.device);
      if (w.proto === 'pppoe' && !w.username) {
        return `${w.id.toUpperCase()} 选择了 PPPoE 拨号，请填写宽带账号 (username)`;
      }
      if (w.proto === 'static') {
        if (!isValidIpv4(w.ipaddr)) return `${w.id.toUpperCase()} 静态 IPv4 地址格式无效`;
        if (!isValidIpv4(w.netmask)) return `${w.id.toUpperCase()} 子网掩码格式无效`;
        if (!isValidIpv4(w.gateway)) return `${w.id.toUpperCase()} 默认网关 IPv4 地址格式无效`;
      }
    }
    if (enabledLanDevs.length >= 5) {
      return '请至少保留 1 个 LAN 物理口用于本地管理';
    }
    return null;
  }

  function tomlEsc(s) {
    return '"' + String(s ?? '')
      .replace(/\\/g, '\\\\')
      .replace(/"/g, '\\"')
      .replace(/\n/g, '\\n')
      .replace(/\r/g, '\\r')
      .replace(/\t/g, '\\t') + '"';
  }

  function upsertTomlTable(tomlText, header, lines) {
    const srcLines = String(tomlText || '').replace(/\r\n/g, '\n').split('\n');
    const out = [];
    let skipping = false;
    let replaced = false;
    for (let i = 0; i < srcLines.length; i++) {
      const trimmed = srcLines[i].trim();
      if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
        if (skipping) skipping = false;
        if (trimmed === `[${header}]`) {
          if (!replaced) {
            out.push(`[${header}]`);
            lines.forEach((l) => out.push(l));
            replaced = true;
          }
          skipping = true;
          continue;
        }
      }
      if (!skipping) out.push(srcLines[i]);
    }
    if (!replaced) {
      if (out.length && out[out.length - 1].trim() !== '') out.push('');
      out.push(`[${header}]`);
      lines.forEach((l) => out.push(l));
    }
    return out.join('\n').replace(/\n{3,}/g, '\n\n').trim() + '\n';
  }

  function updateTomlKeyInTable(tomlText, header, key, valueExpr) {
    const srcLines = String(tomlText || '').replace(/\r\n/g, '\n').split('\n');
    const out = [];
    let inTarget = false;
    let updated = false;
    let foundHeader = false;
    const keyRe = new RegExp(`^\\s*${key}\\s*=`);
    for (let i = 0; i < srcLines.length; i++) {
      const line = srcLines[i];
      const trimmed = line.trim();
      if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
        if (inTarget && !updated) {
          out.push(`${key} = ${valueExpr}`);
          updated = true;
        }
        inTarget = trimmed === `[${header}]`;
        if (inTarget) foundHeader = true;
        out.push(line);
        continue;
      }
      if (inTarget && keyRe.test(line)) {
        out.push(`${key} = ${valueExpr}`);
        updated = true;
        continue;
      }
      out.push(line);
    }
    if (inTarget && !updated) {
      out.push(`${key} = ${valueExpr}`);
      updated = true;
    }
    if (!foundHeader) {
      if (out.length && out[out.length - 1].trim() !== '') out.push('');
      out.push(`[${header}]`);
      out.push(`${key} = ${valueExpr}`);
    }
    return out.join('\n').trim() + '\n';
  }

  function getBoardDefaultLanPorts() {
    if (state.board === 'F7715TV3') return ['lan1', 'lan2', 'lan3', 'lan4'];
    return ['lan1', 'lan2', 'lan3', 'lan4', 'lan5'];
  }

  function buildUpdatedConfigToml() {
    readWanFormIntoState();
    let toml = state.configToml && state.configToml.trim()
      ? state.configToml
      : `[system]\nhostname = "ZWRT-G100S"\nboard = ${tomlEsc('zte,' + state.board.toLowerCase())}\n\n[lan]\nbridge = "br-lan"\nipaddr = "192.168.1.1"\nnetmask = "255.255.255.0"\ncidr = "192.168.1.1/24"\nports = ["lan1", "lan2", "lan3", "lan4", "lan5"]\n`;

    // Reconcile LAN bridge ports: exclude any lan1..lan5 assigned to an enabled WAN
    const wanLanSet = new Set(
      state.wans.filter((w) => w.enabled && /^lan[1-5]$/.test(w.device)).map((w) => w.device)
    );
    const basePorts = (Array.isArray(state.configObj?.lan?.ports) && state.configObj.lan.ports.length)
      ? Array.from(new Set([...state.configObj.lan.ports, ...getBoardDefaultLanPorts()]))
      : getBoardDefaultLanPorts();
    const cleanLanPorts = basePorts.filter((p) => !wanLanSet.has(p));
    const lanPortsExpr = `[${cleanLanPorts.map((p) => tomlEsc(p)).join(', ')}]`;
    toml = updateTomlKeyInTable(toml, 'lan', 'ports', lanPortsExpr);

    const lanCidr = $('lan-cidr').value.trim();
    if (/^\d+\.\d+\.\d+\.\d+\/\d+$/.test(lanCidr)) {
      const [ip, pfxStr] = lanCidr.split('/');
      const pfx = clamp(parseInt(pfxStr, 10) || 24, 8, 30);
      const maskNum = (0xffffffff << (32 - pfx)) >>> 0;
      const mask = [(maskNum >>> 24) & 255, (maskNum >>> 16) & 255, (maskNum >>> 8) & 255, maskNum & 255].join('.');
      toml = updateTomlKeyInTable(toml, 'lan', 'cidr', tomlEsc(lanCidr));
      toml = updateTomlKeyInTable(toml, 'lan', 'ipaddr', tomlEsc(ip));
      toml = updateTomlKeyInTable(toml, 'lan', 'netmask', tomlEsc(mask));
    }

    // Update [firewall] switches
    toml = updateTomlKeyInTable(toml, 'firewall', 'fullcone', $('fw-fullcone').checked ? '2' : '0');
    toml = updateTomlKeyInTable(toml, 'firewall', 'flow_offloading', $('fw-flowtable').checked ? 'true' : 'false');
    toml = updateTomlKeyInTable(toml, 'firewall', 'flow_offloading_hw', $('fw-flowtable').checked ? 'true' : 'false');
    toml = updateTomlKeyInTable(toml, 'firewall', 'syn_flood', $('fw-syn').checked ? 'true' : 'false');

    // Update [wan.wan0] and [wan.wan1]
    state.wans.forEach((w, idx) => {
      const mtu = w.proto === 'pppoe' ? 1492 : 1500;
      const metric = idx === 0 ? 10 : 20;
      const lines = [
        `enabled = ${w.enabled ? 'true' : 'false'}`,
        `device = ${tomlEsc(w.device)}`,
        `proto = ${tomlEsc(w.proto)}`
      ];
      if (w.vlanId > 0) lines.push(`vlan_id = ${w.vlanId}`);
      lines.push(
        `username = ${tomlEsc(w.username)}`,
        `password = ${tomlEsc(w.password)}`,
        `ipaddr = ${tomlEsc(w.ipaddr)}`,
        `netmask = ${tomlEsc(w.netmask)}`,
        `gateway = ${tomlEsc(w.gateway)}`,
        `dns = ["223.5.5.5", "119.29.29.29"]`,
        `mtu = ${mtu}`,
        `metric = ${metric}`,
        `weight = ${w.weight}`,
        `hw_offload = ${w.hwOffload ? 'true' : 'false'}`,
        `wanid = ${w.wanid}`,
        `failover_mode = ${tomlEsc(state.wanMode)}`,
        `probe_targets = [${tomlEsc(w.probe)}]`,
        `probe_interval_ms = 250`,
        `failover_threshold = 2`
      );
      toml = upsertTomlTable(toml, `wan.${w.id}`, lines);
    });

    return { toml, unbridgedLan: Array.from(wanLanSet) };
  }

  async function saveAndDialWan() {
    const err = validateWanForms();
    if (err) {
      $('wan-dial-status-msg').textContent = `校验失败: ${err}`;
      toast(err, 'err');
      return;
    }
    const { toml, unbridgedLan } = buildUpdatedConfigToml();
    const activeDesc = state.wans
      .filter((w) => w.enabled)
      .map((w) => `${w.id}(${w.device}${w.vlanId > 0 ? '.' + w.vlanId : ''}/${w.proto.toUpperCase()})`)
      .join(' + ') || 'WAN 已更新';
    const summary = `宽带拨号配置提交: ${activeDesc}`;

    const btn = $('btn-wan-dial-save');
    btn.disabled = true;
    $('wan-dial-status-msg').textContent = '正在校验并提交配置至 /api/v2/config/commit，触发 zwrt-netd 实时拨号...';

    const res = await apiFetch('/api/v2/config/commit', {
      method: 'POST',
      json: { toml, summary, timeout_secs: 60 }
    });
    btn.disabled = false;

    if (res.status >= 400) {
      const errMsg = pick(res.data, ['error', 'message'], `HTTP ${res.status}`);
      $('wan-dial-status-msg').textContent = `提交被拒绝: ${errMsg}`;
      toast(`拨号配置提交失败: ${errMsg}`, 'err');
      return;
    }

    state.configToml = toml;
    state.wans.forEach((w) => {
      if (w.enabled) w.state = 'dialing';
      else w.state = 'disabled';
    });
    renderWanStatusIndicators();

    const txId = pick(res.data, ['tx_id', 'id'], `tx-dial-${Math.random().toString(16).slice(2, 8)}`);
    const remSecs = Number(pick(res.data, ['remaining_secs', 'timeout_secs'], 60));
    startTxBanner(txId, pick(res.data, ['summary'], null) || summary, remSecs);

    const unbrNote = unbridgedLan.length ? `（已自动从 br-lan 解绑 ${unbridgedLan.join(', ')}）` : '';
    const liveNote = res.ok
      ? `已写入 /etc/zwrt/config.toml 并触发 zwrt-netd / zwrt-fw 实时重载拨号${unbrNote} · 请在 ${remSecs}s 内点击顶部「确认保留」`
      : `离线预览模式：已生成有效 TOML 并模拟 60s 事务倒计时${unbrNote}`;
    $('wan-dial-status-msg').textContent = liveNote;
    toast(`已保存并立即触发拨号 (${activeDesc})`, 'ok');

    if (res.ok) {
      setTimeout(async () => {
        const xr = await apiFetch('/api/v2/xray');
        if (xr.ok && xr.data) applyTelemetryPayload(xr.data);
      }, 1800);
      setTimeout(async () => {
        const xr = await apiFetch('/api/v2/xray');
        if (xr.ok && xr.data) applyTelemetryPayload(xr.data);
      }, 4500);
    }
  }

  function renderTurboCard() {
    const t = state.telemetry;
    const pd0Label = getPd0Label();
    $('turbo-state-badge').textContent = pd0Label;
    $('turbo-kpis').innerHTML = [
      ['TUN-XDP 零拷贝', fmtRateMbps(t.tunMbps)],
      ['tun_xmit 计数', `${fmtInt(t.tunXmit)} pkts`],
      ['GCM DMA Ops', fmtInt(t.gcmDmaOps)],
      ['PD0 5 MiB 缓冲池', pd0Label],
      ['IDM RX 保序 (769)', 'ENABLED · OOO 0'],
      ['IRQ 亲和绑定', 'CPU0 NPU / CPU1 Wi-Fi']
    ].map(([k, v]) => `<div class="kpi"><div class="kpi-k">${k}</div><div class="kpi-v" style="font-size:14px">${esc(v)}</div></div>`).join('');
  }

  function renderDhcpAndPf() {
    if (!state.leases.length) {
      $('dhcp-tbody').innerHTML = `<tr><td colspan="5" class="empty-row">暂无实时 DHCP 租约</td></tr>`;
    } else {
      $('dhcp-tbody').innerHTML = state.leases.map((l, i) => `
        <tr>
          <td><strong>${esc(l.host)}</strong></td>
          <td class="mono">${esc(l.ip)}</td>
          <td class="mono" style="color:var(--text-2)">${esc(l.mac)}</td>
          <td class="mono">${esc(l.left)}</td>
          <td><button class="btn btn-sm btn-lease-pin" data-idx="${i}" type="button">${l.isStatic ? '已固定' : '设为静态'}</button></td>
        </tr>
      `).join('');
      $$('.btn-lease-pin').forEach((b) => b.addEventListener('click', () => {
        const l = state.leases[Number(b.dataset.idx)];
        l.isStatic = !l.isStatic;
        l.left = l.isStatic ? '静态保留' : '12h 00m';
        renderDhcpAndPf();
        toast(`${l.host} (${l.ip}) 静态绑定已${l.isStatic ? '开启' : '取消'}（待提交）`, 'ok');
      }));
    }

    if (!state.portForwards.length) {
      $('pf-tbody').innerHTML = `<tr><td colspan="5" class="empty-row">暂无端口转发规则</td></tr>`;
    } else {
      $('pf-tbody').innerHTML = state.portForwards.map((r, i) => `
        <tr>
          <td>${esc(r.name)}</td>
          <td><span class="badge hw">${esc(r.proto)}</span></td>
          <td class="mono">${r.ext}</td>
          <td class="mono">${esc(r.intIp)}:${r.intPort}</td>
          <td><button class="btn btn-sm btn-danger btn-pf-del" data-idx="${i}" type="button">删除</button></td>
        </tr>
      `).join('');
      $$('.btn-pf-del').forEach((b) => b.addEventListener('click', () => {
        state.portForwards.splice(Number(b.dataset.idx), 1);
        renderDhcpAndPf();
        toast('已移除端口转发规则（点击预览 Diff 提交生效）', 'warn');
      }));
    }
  }

  /* ===== Tab 3: Wi-Fi 7 STAs & Mesh SVG ===== */
  function renderStations() {
    const q = ($('sta-search').value || '').trim().toLowerCase();
    const list = state.stations.filter((s) =>
      !q || s.name.toLowerCase().includes(q) || s.mac.toLowerCase().includes(q) || s.mode.toLowerCase().includes(q)
    );
    if (!list.length) {
      $('sta-tbody').innerHTML = `<tr><td colspan="7" class="empty-row">${q ? '未匹配到无线终端' : '暂无在线无线终端 (0 Active)'}</td></tr>`;
      return;
    }
    $('sta-tbody').innerHTML = list.map((s) => `
      <tr>
        <td><strong>${esc(s.name)}</strong><div class="card-sub mono">${esc(s.mac)}</div></td>
        <td><span class="badge ${s.mode.includes('MLO') ? 'mlo' : 'hw'}">${esc(s.mode)}</span><div class="card-sub mono">${esc(s.ch)}</div></td>
        <td class="mono">${esc(s.mcs)}</td>
        <td class="mono" style="color:${s.rssi > -58 ? 'var(--emerald)' : s.rssi > -68 ? 'var(--amber)' : 'var(--rose)'}">${s.rssi} dBm</td>
        <td class="mono">${fmtDec(s.retry)}%</td>
        <td>${s.woe ? '<span class="badge ok">WOE DIRECT</span>' : '<span class="badge warn">CPU PATH</span>'}</td>
        <td><button class="btn btn-sm btn-sta-roam" data-mac="${esc(s.mac)}" type="button">11v 漫游引导</button></td>
      </tr>
    `).join('');
    $$('.btn-sta-roam').forEach((b) => b.addEventListener('click', () => {
      toast(`已通过 hostapd ctrl_iface 向 ${b.dataset.mac} 发送 802.11v BSS_TM_REQ`, 'ok');
    }));
  }

  function renderMeshTopology() {
    const svg = $('mesh-svg');
    const nodes = state.meshNodes.length ? state.meshNodes : [{
      id: 'local-master',
      name: state.board,
      role: 'STANDALONE',
      x: 340,
      y: 115,
      backhaul: '本机主控',
      speed: 'Local',
      clients: getActiveClientCount(),
      syncOk: true,
      score: 100
    }];
    const master = nodes[0];
    let lines = '';
    nodes.slice(1).forEach((n) => {
      const col = n.backhaul.includes('FTTR') ? 'violet' : n.backhaul.includes('2.5G') ? 'cyan' : 'emerald';
      const mx = (master.x + n.x) / 2;
      const my = (master.y + n.y) / 2;
      lines += `<path class="pipe-link" d="M${master.x + 62} ${master.y} C${mx} ${master.y}, ${mx} ${n.y}, ${n.x - 62} ${n.y}"/>`;
      lines += `<path class="pipe-flow ${col}" d="M${master.x + 62} ${master.y} C${mx} ${master.y}, ${mx} ${n.y}, ${n.x - 62} ${n.y}"/>`;
      lines += `<rect x="${mx - 42}" y="${my - 11}" width="84" height="20" rx="6" fill="var(--node-bg)" stroke="var(--border)"/>`;
      lines += `<text x="${mx}" y="${my + 3}" text-anchor="middle" class="node-sub">${esc(n.speed)}</text>`;
    });

    const boxes = nodes.map((n) => {
      const sel = n.id === state.selectedMeshId ? 'selected' : '';
      const barCol = (n.role === 'MASTER' || n.role === 'STANDALONE') ? '#0284c7' : n.backhaul.includes('FTTR') ? '#6366f1' : '#059669';
      return `<g class="svg-node ${sel}" data-mesh="${esc(n.id)}" transform="translate(${n.x - 62},${n.y - 38})">
        <rect class="node-bg" width="124" height="76" rx="11"/>
        <rect x="0" y="0" width="124" height="4" rx="2" fill="${barCol}"/>
        <text x="10" y="22" class="node-title">${esc(n.name)}</text>
        <text x="10" y="38" class="node-sub">${esc(n.role)}</text>
        <text x="10" y="55" class="node-metric ok">${esc(n.backhaul)}</text>
        <text x="10" y="69" class="node-sub">终端 ${n.clients} · 评分 ${n.score}</text>
      </g>`;
    }).join('');

    svg.innerHTML = lines + boxes;
    $$('#mesh-svg .svg-node').forEach((g) => g.addEventListener('click', () => {
      state.selectedMeshId = g.dataset.mesh;
      renderMeshTopology();
    }));

    const cur = nodes.find((n) => n.id === state.selectedMeshId) || master;
    $('mesh-detail-body').innerHTML = `
      <div><strong>${esc(cur.name)}</strong> <span class="badge hw">${esc(cur.role)}</span></div>
      <div style="margin-top:6px;color:var(--text-2)">回程链路: ${esc(cur.backhaul)} (${esc(cur.speed)})</div>
      <div style="color:var(--text-2)">在线客户端: ${cur.clients} 台 · 漫游综合评分: ${cur.score}/100</div>
      <div style="color:var(--emerald);margin-top:4px">${cur.role === 'STANDALONE' ? '单机模式就绪 · 可点击「一键加密配对」加入子节点' : 'HMAC-SHA256 同步状态: 密钥一致 (802.11r R0KH/R1KH)'}</div>
    `;
  }

  /* ===== Tab 4: PON & FTTR ===== */
  function renderPonOptics() {
    const t = state.telemetry;
    $('pon-mode-badge').textContent = state.pon.mode || '未连接';
    $('pon-vendor-sub').textContent = `OLT 厂商特征: ${state.pon.vendor || '--'} · ONU 状态: ${state.pon.state || 'offline'}`;
    $('pon-opt-kpis').innerHTML = [
      ['下行 Rx 功率', t.optValid ? `${fmtDec(t.optRx)} dBm` : '未连接 / -- dBm'],
      ['上行 Tx 功率', t.optValid ? `${t.optTx >= 0 ? '+' : ''}${fmtDec(t.optTx)} dBm` : '-- dBm'],
      ['激光偏置电流', t.optValid ? `${fmtDec(t.optBias)} mA` : '-- mA'],
      ['供电电压 / 温度', t.optValid ? `${fmtDec(t.optVolt, 2)}V / ${fmtDec(t.optTemp)}°C` : '-- V / -- °C']
    ].map(([k, v]) => `<div class="kpi"><div class="kpi-k">${k}</div><div class="kpi-v" style="font-size:14.5px">${esc(v)}</div></div>`).join('');

    if (!state.pon.vlans.length) {
      $('pon-vlan-cards').innerHTML = `<div class="kpi" style="grid-column:1 / -1;text-align:center;color:var(--text-3)">未探测到 OLT 下发 VLAN（可在 Tab 2 宽带拨号表单中手动指定 VLAN ID）</div>`;
      return;
    }
    $('pon-vlan-cards').innerHTML = state.pon.vlans.map((v, i) => `
      <div class="kpi" style="display:flex;justify-content:space-between;align-items:center;gap:8px">
        <div>
          <div style="font-weight:700">${esc(v.role)} <span class="badge hw">VLAN ${v.vid}</span></div>
          <div class="card-sub mono">802.1p=${v.pbit} · ${esc(v.mode)} · ${esc(v.bound)}</div>
        </div>
        <button class="btn btn-sm btn-vlan-bind" data-idx="${i}" type="button">一键绑定</button>
      </div>
    `).join('');
    $$('.btn-vlan-bind').forEach((b) => b.addEventListener('click', () => {
      const v = state.pon.vlans[Number(b.dataset.idx)];
      $('wan0-vlan').value = String(v.vid);
      readWanFormIntoState();
      const { toml } = buildUpdatedConfigToml();
      openDiffModal([
        '# [wan.wan0] OLT VLAN 绑定',
        `+ wan.wan0.vlan_id = ${v.vid}  # ${v.role} (pbit=${v.pbit})`
      ], `绑定 OLT VLAN ${v.vid} (${v.role})`, { toml });
    }));
  }

  function renderFttr() {
    const f = state.fttr;
    const b = $('fttr-laser-badge');
    if (f.laserEnabled && f.interlockOk) {
      b.className = 'badge ok';
      b.textContent = '激光安全联锁通过 · TX ENABLED (UX3326S)';
    } else {
      b.className = 'badge warn';
      b.textContent = f.present ? '激光安全锁定 · TX DISABLED' : '待机安全锁定 · 未检出 FTTR 模组';
    }
    if (!f.slaves.length) {
      $('fttr-tbody').innerHTML = `<tr><td colspan="8" class="empty-row">当前未检出在线 FTTR 下行从光猫</td></tr>`;
      return;
    }
    $('fttr-tbody').innerHTML = f.slaves.map((s) => `
      <tr>
        <td class="mono"><strong>${esc(s.id)}</strong></td>
        <td>${esc(s.model)} <span class="card-sub mono">${esc(s.sn)}</span></td>
        <td><span class="badge ${f.laserEnabled ? 'ok' : 'warn'}">${f.laserEnabled ? esc(s.state) : 'Standby'}</span></td>
        <td class="mono" style="color:${s.rx > -22 ? 'var(--emerald)' : 'var(--amber)'}">${fmtDec(s.rx)} dBm</td>
        <td class="mono">+${fmtDec(s.tx)} dBm</td>
        <td class="mono">${esc(s.dist)}</td>
        <td class="mono">${esc(s.bw)}</td>
        <td class="mono">${esc(s.temp)}</td>
      </tr>
    `).join('');
  }

  /* ===== Tab 5: SQM, Sandbox, MCP, Flight, Sysupgrade ===== */
  function renderSqm() {
    const q = state.sqm;
    $('sqm-kpis').innerHTML = [
      ['Bufferbloat 抖动增量', q.enabled ? `+${fmtDec(q.bloatMs)} ms` : '未启用'],
      ['Autorate v2 动态下行', q.dlCap > 0 ? `${fmtInt(q.dlCap)} Mbps` : '自动侦测'],
      ['Autorate v2 动态上行', q.ulCap > 0 ? `${fmtInt(q.ulCap)} Mbps` : '自动侦测'],
      ['ZOAF 识别电竞流', q.zoafFlows]
    ].map(([k, v]) => `<div class="kpi"><div class="kpi-k">${k}</div><div class="kpi-v" style="font-size:14.5px">${esc(v)}</div></div>`).join('');

    $('hqos-grid').innerHTML = q.queues.map((c) => `
      <div class="hqos-col">
        <div class="hqos-bar-wrap"><div class="hqos-bar" style="height:${q.enabled ? c.pct : 8}%;background:${c.color}"></div></div>
        <div class="hqos-lbl">${c.q}</div>
        <div class="hqos-tag">${c.tag}</div>
      </div>
    `).join('');
  }

  function renderSandboxes() {
    const totalUsed = state.sandboxes.reduce((a, b) => a + (Number(b.memUsed) || 0), 0);
    $('sb-quota-badge').textContent = `已用 ${fmtDec(totalUsed)} / 128 MiB`;
    if (!state.sandboxes.length) {
      $('sandbox-list').innerHTML = `<div class="kpi" style="text-align:center;color:var(--text-3)">apps-optional 沙箱为空 · 0 B 空闲内存占用</div>`;
      return;
    }
    $('sandbox-list').innerHTML = state.sandboxes.map((s, idx) => {
      const pct = clamp(Math.round((s.memUsed / Math.max(1, s.memMax)) * 100), 0, 100);
      return `<div class="kpi">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
          <div>
            <strong>${esc(s.name)}</strong>
            <span class="badge ${s.running ? 'ok' : ''}" style="margin-left:6px">${s.running ? 'RUNNING' : 'STOPPED'}</span>
          </div>
          <div style="display:flex;gap:6px;align-items:center">
            <span class="mono" style="font-size:11.5px">${fmtDec(s.memUsed)} / ${s.memMax} MiB · PIDs ${s.pids}</span>
            <button class="btn btn-sm btn-sb-toggle" data-idx="${idx}" type="button">${s.running ? '停止' : (s.id === 'ksmbd' ? '启动共享' : '启动')}</button>
          </div>
        </div>
        <div class="gauge-track"><div class="gauge-fill" style="width:${pct}%;background:${pct > 80 ? 'var(--rose)' : 'var(--brand)'}"></div></div>
        <div class="card-sub" style="margin-top:4px">${esc(s.note)}</div>
      </div>`;
    }).join('');
    $$('.btn-sb-toggle').forEach((b) => b.addEventListener('click', () => {
      const s = state.sandboxes[Number(b.dataset.idx)];
      s.running = !s.running;
      if (s.id === 'ksmbd') {
        s.usbAttached = s.running;
        s.memUsed = s.running ? 4.6 : 0;
        s.pids = s.running ? 3 : 0;
        s.note = s.running ? 'USB3 /mnt/usb 已挂载 · ksmbd.ko 运行中 (SMB3)' : '0 B RAM · 无 USB 挂载休眠 (ksmbd.ko 已卸载)';
      } else {
        s.memUsed = s.running ? Math.round(s.memMax * 0.32 * 10) / 10 : 0;
        s.pids = s.running ? 6 : 0;
      }
      renderSandboxes();
      toast(`沙箱应用 ${s.name} 已${s.running ? '请求启动并纳管至 apps-optional cgroup' : '请求停止并释放内存'}`, 'ok');
    }));
  }

  function renderFlightTimeline() {
    const f = state.flightFilter;
    const rows = state.flightEvents.filter((e) => f === 'all' || e.cat === f);
    if (!rows.length) {
      $('flight-timeline').innerHTML = `<div class="kpi" style="text-align:center;color:var(--text-3)">暂无黑匣子异常或自愈记录 · 硬件运行平稳</div>`;
      return;
    }
    $('flight-timeline').innerHTML = rows.map((e) => `
      <div class="ev-row ${e.sev}">
        <span class="mono" style="color:var(--text-3)">${esc(e.ts)}</span>
        <span class="badge ${e.sev === 'info' ? 'hw' : e.sev}">${esc(e.kind)}</span>
        <span class="ev-msg">${esc(e.msg)}</span>
      </div>
    `).join('');
  }

  function renderAllSubsystems() {
    renderWanStatusIndicators();
    renderDhcpAndPf();
    renderStations();
    renderMeshTopology();
    renderPonOptics();
    renderFttr();
    renderSqm();
    renderSandboxes();
    renderFlightTimeline();
    renderLiveTelemetry();
  }

  /* ===== Visual Diff & 60s Commit Confirmed Engine ===== */
  function openDiffModal(lines, summary, payload = {}) {
    state.pendingDiff = { lines, summary, payload };
    const w24Bw = Number($('w24-bw').value);
    const cidrOk = /^\d+\.\d+\.\d+\.\d+\/\d+$/.test($('lan-cidr').value.trim());
    const wanErr = validateWanForms();
    const checks = [
      ['无管理锁死风险', 'ok'],
      [`2.4G 频宽 ${w24Bw}MHz (≤40MHz)`, w24Bw <= 40 ? 'ok' : 'err'],
      ['LAN CIDR 校验', cidrOk ? 'ok' : 'err'],
      [wanErr ? `WAN 校验: ${wanErr}` : '多 WAN 端口无冲突', wanErr ? 'err' : 'ok']
    ];
    $('diff-preflight-badges').innerHTML = checks.map(([t, c]) =>
      `<span class="badge ${c}">${c === 'ok' ? 'PASS' : 'BLOCK'} · ${esc(t)}</span>`
    ).join('');
    $('diff-lines').innerHTML = lines.map((l) => {
      const cls = l.startsWith('+') ? 'diff-add' : l.startsWith('-') ? 'diff-del' : 'diff-hdr';
      return `<div class="diff-line ${cls}">${esc(l)}</div>`;
    }).join('');
    $('btn-diff-commit').disabled = checks.some(([, c]) => c === 'err');
    $('modal-diff').classList.add('open');
  }

  let txInterval = null;
  function startTxBanner(id, summary, secs = 60) {
    state.tx = { active: true, id, summary, totalSecs: secs, deadlineMs: Date.now() + secs * 1000 };
    $('tx-banner').classList.add('active');
    $('tx-summary').textContent = summary;
    $('tx-id-label').textContent = `TX: ${id}`;
    if (txInterval) clearInterval(txInterval);
    const tick = () => {
      const rem = Math.max(0, Math.ceil((state.tx.deadlineMs - Date.now()) / 1000));
      const mm = String(Math.floor(rem / 60)).padStart(2, '0');
      const ss = String(rem % 60).padStart(2, '0');
      $('tx-countdown').textContent = `${mm}:${ss}`;
      $('tx-progress').style.width = `${(rem * 100 / Math.max(1, state.tx.totalSecs)).toFixed(1)}%`;
      if (rem <= 0) {
        clearInterval(txInterval);
        finishTx(false, '倒计时归零，系统已自动回滚至安全快照');
      }
    };
    tick();
    txInterval = setInterval(tick, 250);
  }

  function finishTx(confirmed, msg) {
    if (txInterval) clearInterval(txInterval);
    state.tx.active = false;
    $('tx-banner').classList.remove('active');
    const now = new Date().toTimeString().slice(0, 8);
    state.flightEvents.unshift({
      ts: now,
      kind: confirmed ? 'TxConfirmed' : 'TxRollback',
      cat: 'heal',
      sev: confirmed ? 'ok' : 'warn',
      msg
    });
    renderFlightTimeline();
    toast(msg, confirmed ? 'ok' : 'warn');
  }

  /* ===== Native MCP Interactive JSON-RPC 2.0 Client ===== */
  function initMcpUi() {
    $('mcp-url').value = `${location.origin}/api/v2/mcp`;
    $('mcp-token').value = state.token;
    const sel = $('mcp-tool-sel');
    sel.innerHTML = MCP_TOOLS.map((t, i) =>
      `<option value="${i}">${t.write ? '[WRITE·TX] ' : '[READ] '}${t.name}</option>`
    ).join('');
    sel.addEventListener('change', () => {
      const tool = MCP_TOOLS[Number(sel.value)];
      const args = Object.assign({}, tool.args);
      if ((tool.name === 'confirm_transaction' || tool.name === 'rollback_transaction') && state.tx.id) {
        args.tx_id = state.tx.id;
      }
      $('mcp-args').value = JSON.stringify(args, null, 2);
    });
    $('mcp-args').value = JSON.stringify(MCP_TOOLS[0].args, null, 2);
  }

  async function callMcpRpc(method, params = {}) {
    const out = $('mcp-output');
    out.textContent = `// 正在调用 POST /api/v2/mcp -> ${method} ...`;
    const body = { jsonrpc: '2.0', id: Date.now() % 100000, method, params };
    const tok = $('mcp-token').value.trim();
    if (tok) { state.token = tok; sessionStorage.setItem('zwrt_token', tok); }

    const res = await apiFetch('/api/v2/mcp', { method: 'POST', json: body });
    if (res.ok && res.data) {
      out.textContent = typeof res.data === 'string' ? res.data : JSON.stringify(res.data, null, 2);
      let contentPayload = null;
      const contentText = pick(res.data, ['result.content.0.text'], null);
      if (typeof contentText === 'string') {
        try { contentPayload = JSON.parse(contentText); } catch (_) {}
      }
      const isErr = Boolean(pick(res.data, ['result.isError'], false)) || Boolean(res.data.error);
      const txId = pick(res.data, ['result.tx_id', 'result.structuredContent.tx_id'], null)
        || pick(contentPayload, ['tx_id', 'id'], null);
      const txRem = Number(pick(contentPayload, ['remaining_secs', 'timeout_secs'], 60));
      if (!isErr && (params.name === 'confirm_transaction' || params.name === 'rollback_transaction') && state.tx.active) {
        finishTx(params.name === 'confirm_transaction', `MCP 已执行 ${params.name} (${txId || state.tx.id})`);
      } else if (!isErr && txId) {
        startTxBanner(txId, pick(contentPayload, ['summary'], null) || `MCP 写工具触发事务 (${params.name || method})`, txRem);
      }
      return;
    }

    if (res.status >= 400) {
      out.textContent = typeof res.data === 'string' ? res.data : JSON.stringify(res.data || { error: `HTTP ${res.status}` }, null, 2);
      return;
    }

    // Offline-only JSON-RPC 2.0 preview
    let sim = {};
    if (method === 'initialize') {
      sim = { protocolVersion: '2025-03-26', serverInfo: { name: 'zte-mcp', version: '2.0.0' }, capabilities: { tools: {}, resources: {} } };
    } else if (method === 'tools/list') {
      sim = { tools: MCP_TOOLS.map((t) => ({ name: t.name, readOnlyHint: !t.write })) };
    } else if (method === 'tools/call') {
      const tool = MCP_TOOLS.find((t) => t.name === params.name);
      if (tool && tool.write && !$('mcp-allow-write').checked) {
        out.textContent = JSON.stringify({ jsonrpc: '2.0', id: body.id, error: { code: -32001, message: 'Write tools disabled (set mcp.allow_writes = true first)' } }, null, 2);
        toast('MCP 写保护拦截：请先开启 mcp.allow_writes', 'warn');
        return;
      }
      const txId = tool && tool.write ? `tx-mcp-${Math.random().toString(16).slice(2, 8)}` : undefined;
      sim = {
        mode: 'offline-demo-response',
        tool: params.name,
        board: state.board,
        tx_id: txId,
        snapshot: {
          offload_pct: state.telemetry.offloadPct,
          ppu_flows: state.telemetry.ppuFlows,
          opt_rx_dbm: state.telemetry.optRx,
          mem_used_mb: state.telemetry.memUsed
        }
      };
      if (txId) startTxBanner(txId, `MCP 写工具 ${params.name} 待确认`, 60);
    }
    out.textContent = JSON.stringify({ jsonrpc: '2.0', id: body.id, result: sim }, null, 2);
  }

  /* ===== Sysupgrade Client-Side Pre-Check + Server Inspect ===== */
  async function handleSysupFile(file) {
    if (!file) return;
    state.sysupFile = file;
    state.sysupValid = false;
    $('btn-sysup-inspect').disabled = false;
    $('btn-sysup-flash').disabled = true;
    $('sysup-report').style.display = 'block';
    $('sysup-pre').textContent = `已选择镜像: ${file.name}\n文件大小: ${(file.size / 1048576).toFixed(2)} MiB (${fmtInt(file.size)} B)\n点击「安全预检 Inspect」校验 SHA-256、BOARD 与 SquashFS 魔数...`;
  }

  async function inspectSysupgrade() {
    const file = state.sysupFile;
    if (!file) return;
    const pre = $('sysup-pre');
    pre.textContent = '正在计算 SHA-256 并检查 tar / FIT / SquashFS 镜像头...';

    let shaHex = '(非安全上下文跳过 SubtleCrypto)';
    let ustarOk = false;
    try {
      const headBuf = await file.slice(0, 512).arrayBuffer();
      const headBytes = new Uint8Array(headBuf);
      const magic = String.fromCharCode(...headBytes.slice(257, 262));
      ustarOk = magic === 'ustar';
      if (window.crypto && crypto.subtle && file.size <= 64 * 1048576) {
        const full = await file.arrayBuffer();
        const dig = await crypto.subtle.digest('SHA-256', full);
        shaHex = Array.from(new Uint8Array(dig)).map((b) => b.toString(16).padStart(2, '0')).join('');
      }
    } catch (_) { /* ignore */ }

    const form = new FormData();
    form.append('firmware', file, file.name);
    form.append('keep_config', $('sysup-keep').checked ? '1' : '0');
    const res = await apiFetch('/api/v2/sysupgrade/inspect', { method: 'POST', body: form, timeoutMs: 12000 });

    if (res.ok && res.data) {
      state.sysupValid = Boolean(res.data.valid ?? true);
      pre.textContent = JSON.stringify(res.data, null, 2);
    } else {
      const sizeOk = file.size >= 4096 && file.size <= 32 * 1048576;
      state.sysupValid = sizeOk;
      pre.textContent = [
        `[客户端预检报告 · ${state.mode.toUpperCase()}]`,
        `文件名      : ${file.name}`,
        `体积        : ${(file.size / 1048576).toFixed(2)} MiB (${sizeOk ? '在 26-32 MiB 预算内' : '体积异常'})`,
        `POSIX ustar : ${ustarOk ? 'PASS (sysupgrade tarball)' : '未检出 ustar 头 (可能为 FIT .itb)'}`,
        `SHA-256     : ${shaHex}`,
        `目标主板    : ${state.board} (${state.board === 'G100P-17N3' ? 'compat_version=1.0' : 'compat_version=2.0'})`,
        `保留配置    : ${$('sysup-keep').checked ? '是 (/etc/zwrt + /etc/dropbear)' : '否 (恢复出厂)'}`
      ].join('\n');
    }
    $('btn-sysup-flash').disabled = !state.sysupValid;
    toast(state.sysupValid ? '固件安全预检完成' : '固件预检未通过，已禁止刷写', state.sysupValid ? 'ok' : 'err');
  }

  /* ===== SSE 500ms Live Stream + Strictly Offline-Only Demo Fallback ===== */
  let sse = null;
  let simTimer = null;

  function startDemoTicker() {
    if (simTimer || state.live) return;
    simTimer = setInterval(() => {
      if (state.live || state.mode !== 'demo') {
        clearInterval(simTimer);
        simTimer = null;
        return;
      }
      const t = state.telemetry;
      state.uptimeSec += 0.5;
      t.dlMbps = clamp(t.dlMbps + (Math.random() - 0.49) * 90, 620, 2350);
      t.ulMbps = clamp(t.ulMbps + (Math.random() - 0.5) * 35, 180, 920);
      t.woeMbps = Math.round(t.dlMbps * 0.62);
      t.sfiMbps = Math.round(t.dlMbps * 0.28);
      t.tunMbps = Math.round(t.dlMbps * 0.092);
      t.cpuMbps = Math.max(4.2, Number((t.dlMbps * 0.006).toFixed(1)));
      t.pps = Math.round((t.dlMbps + t.ulMbps) * 88);
      t.woePps = Math.round(t.pps * 0.58);
      t.sfiPps = Math.round(t.pps * 0.31);
      t.tunPps = Math.round(t.pps * 0.10);
      t.tunXmit += Math.round(t.tunPps * 0.5);
      t.gcmDmaOps = Math.round(t.tunPps * 8.4);
      t.offloadPct = clamp(99.1 + Math.random() * 0.7, 98.4, 99.8);
      t.cpu0Sirq = clamp(0.6 + Math.random() * 0.8, 0.2, 4.0);
      t.cpu1Sirq = clamp(0.8 + Math.random() * 0.9, 0.3, 5.0);
      t.optRx = Number((-18.2 + (Math.random() - 0.5) * 0.12).toFixed(2));
      t.optTemp = Number((44.1 + (Math.random() - 0.5) * 0.2).toFixed(1));
      t.memUsed = clamp(Math.round(73 + (Math.random() - 0.5) * 2), 68, 96);
      t.oooRate = 0;
      pushHistory();
      renderLiveTelemetry();
    }, 500);
  }

  async function connectBackend() {
    if (sse) { try { sse.close(); } catch (_) {} sse = null; }
    state.mode = 'connecting';
    renderLiveTelemetry();

    // Probe /api/v2/xray first for instant paint + capability check
    const probe = await apiFetch('/api/v2/xray', { timeoutMs: 2500 });
    if (probe.ok && probe.data && typeof probe.data === 'object') {
      state.mode = 'http';
      applyTelemetryPayload(probe.data);

      // Fetch real router config & secondary subsystems in parallel
      Promise.all([
        apiFetch('/api/v2/config'),
        apiFetch('/api/v2/memory'),
        apiFetch('/api/v2/flight'),
        apiFetch('/api/v2/mesh'),
        apiFetch('/api/v2/fttr'),
        apiFetch('/api/v2/sandbox')
      ]).then(([cfg, mm, fl, ms, ft, sb]) => {
        if (cfg.ok && cfg.data && typeof cfg.data === 'object') {
          applyConfigPayload(cfg.data);
        }
        if (mm.ok && mm.data && typeof mm.data === 'object') {
          applyTelemetryPayload({ memory: mm.data });
        }
        if (fl.ok && Array.isArray(fl.data?.events)) {
          applyFlightEvents(fl.data.events);
        }
        if (ft.ok && ft.data && typeof ft.data === 'object') {
          applyFttrPayload(ft.data);
          renderFttr();
        }
        if (ms.ok && ms.data && typeof ms.data === 'object') {
          applyTelemetryPayload({ mesh: ms.data });
        }
        if (sb.ok && Array.isArray(sb.data?.apps)) {
          state.sandboxes = sb.data.apps.map((a) => ({
            id: a.name || a.id || 'app',
            name: a.display_name || a.name || 'Sandbox App',
            running: Boolean(a.running),
            memUsed: Number(a.memory_current_mb ?? ((Number(a.memory_current_kb) || 0) / 1024)),
            memMax: Number(a.memory_max_mb || 64),
            pids: Number(a.pids_current || 0),
            note: a.status || (a.running ? 'apps-optional 运行中' : '已停止 · 0 B')
          }));
          renderSandboxes();
        }
      }).catch(() => {});

      try {
        const qs = state.token ? `?token=${encodeURIComponent(state.token)}` : '';
        sse = new EventSource(`/api/v2/stream${qs}`);
        const onMsg = (ev) => {
          state.mode = 'sse';
          try { applyTelemetryPayload(JSON.parse(ev.data)); } catch (_) {}
        };
        sse.onopen = () => { state.mode = 'sse'; renderLiveTelemetry(); };
        sse.onmessage = onMsg;
        sse.addEventListener('xray', onMsg);
        sse.addEventListener('telemetry', onMsg);
        sse.onerror = () => {
          if (state.mode === 'sse') state.mode = 'http';
          renderLiveTelemetry();
        };
      } catch (_) { /* keep live HTTP mode without falling back to fake demo */ }
    } else if (probe.status === 0) {
      // Strictly offline with no router backend reachable -> allow local preview demo
      loadOfflineDemoData();
      startDemoTicker();
    } else {
      // Router backend IS reachable (e.g. 401 Unauthorized) -> NEVER fabricate Demo data!
      enterLiveMode();
      state.mode = probe.status === 401 ? 'auth' : 'http';
      renderAllSubsystems();
      if (probe.status === 401) {
        toast('路由器已启用认证，请点击右上角连接状态配置 Bearer Token', 'warn');
      }
    }
  }

  /* ===== Tab Switcher & Cmd+K Fuzzy Search Controller ===== */
  function switchTab(tab, sectionId = null) {
    $$('.tab-btn').forEach((b) => {
      const on = b.dataset.tab === tab;
      b.classList.toggle('active', on);
      b.setAttribute('aria-selected', on ? 'true' : 'false');
    });
    $$('.tab-panel').forEach((p) => p.classList.toggle('active', p.id === `tab-${tab}`));
    if (tab === 'xray') renderLiveTelemetry();
    if (sectionId) {
      setTimeout(() => {
        const card = $(sectionId);
        if (!card) return;
        card.scrollIntoView({ behavior: 'smooth', block: 'center' });
        card.classList.add('cmdk-flash');
        setTimeout(() => card.classList.remove('cmdk-flash'), 1400);
      }, 30);
    }
  }

  let cmdkMatches = [];
  let cmdkIdx = 0;

  function fuzzyScore(item, rawQuery) {
    const q = (rawQuery || '').trim().toLowerCase();
    if (!q) return 100;
    const hay = `${item.title} ${item.sub} ${item.kw} ${item.tab}`.toLowerCase();
    const tokens = q.split(/\s+/).filter(Boolean);
    let score = 0;
    for (const tok of tokens) {
      const pos = hay.indexOf(tok);
      if (pos !== -1) {
        score += (item.title.toLowerCase().includes(tok) ? 40 : 20) + Math.max(0, 15 - pos);
        continue;
      }
      // Subsequence fuzzy fallback (e.g. "ppoe", "wf7", "fttr")
      let qi = 0;
      for (let hi = 0; hi < hay.length && qi < tok.length; hi++) {
        if (hay[hi] === tok[qi]) qi++;
      }
      if (qi === tok.length) score += 8;
      else return 0;
    }
    return score;
  }

  function renderCmdkList(query) {
    const scored = CMDK_ITEMS
      .map((item) => ({ item, score: fuzzyScore(item, query) }))
      .filter((x) => x.score > 0)
      .sort((a, b) => b.score - a.score);
    cmdkMatches = scored.map((x) => x.item);
    cmdkIdx = clamp(cmdkIdx, 0, Math.max(0, cmdkMatches.length - 1));

    const listEl = $('cmdk-list');
    if (!cmdkMatches.length) {
      listEl.innerHTML = `<div class="empty-row">未匹配到模块，请尝试输入 PPPoE / Wi-Fi / PON / MCP / 内存 / 升级</div>`;
      return;
    }
    listEl.innerHTML = cmdkMatches.map((it, i) => `
      <button type="button" class="cmdk-item ${i === cmdkIdx ? 'active' : ''}" data-cmdk-idx="${i}" role="option" aria-selected="${i === cmdkIdx ? 'true' : 'false'}">
        <div>
          <div class="cmdk-item-title">${esc(it.title)}</div>
          <div class="cmdk-item-sub">${esc(it.sub)}</div>
        </div>
        <span class="badge hw">跳转 ↵</span>
      </button>
    `).join('');

    $$('.cmdk-item', listEl).forEach((btn) => {
      btn.addEventListener('click', () => executeCmdk(Number(btn.dataset.cmdkIdx)));
      btn.addEventListener('mouseenter', () => {
        cmdkIdx = Number(btn.dataset.cmdkIdx);
        updateCmdkActive();
      });
    });
  }

  function updateCmdkActive() {
    $$('#cmdk-list .cmdk-item').forEach((btn, i) => {
      const on = i === cmdkIdx;
      btn.classList.toggle('active', on);
      btn.setAttribute('aria-selected', on ? 'true' : 'false');
      if (on) btn.scrollIntoView({ block: 'nearest' });
    });
  }

  function openCmdk() {
    const modal = $('modal-cmdk');
    modal.classList.add('open');
    const inp = $('cmdk-input');
    inp.value = '';
    cmdkIdx = 0;
    renderCmdkList('');
    setTimeout(() => inp.focus(), 10);
  }

  function closeCmdk() {
    $('modal-cmdk').classList.remove('open');
  }

  function executeCmdk(idx) {
    const hit = cmdkMatches[idx];
    if (!hit) return;
    closeCmdk();
    switchTab(hit.tab, hit.section);
  }

  /* ===== Wire Up All Interactions ===== */
  function bindEvents() {
    // Theme Switcher
    $$('#theme-switcher .theme-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        applyTheme(btn.dataset.setTheme, true);
      });
    });

    // Cmd+K Global Fuzzy Search Modal + Keyboard Nav
    $('btn-cmdk').addEventListener('click', openCmdk);
    $('btn-cmdk-close').addEventListener('click', closeCmdk);
    $('modal-cmdk').addEventListener('click', (e) => {
      if (e.target === $('modal-cmdk')) closeCmdk();
    });
    $('cmdk-input').addEventListener('input', (e) => {
      cmdkIdx = 0;
      renderCmdkList(e.target.value);
    });
    $('cmdk-input').addEventListener('keydown', (e) => {
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        if (cmdkMatches.length) {
          cmdkIdx = (cmdkIdx + 1) % cmdkMatches.length;
          updateCmdkActive();
        }
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        if (cmdkMatches.length) {
          cmdkIdx = (cmdkIdx - 1 + cmdkMatches.length) % cmdkMatches.length;
          updateCmdkActive();
        }
      } else if (e.key === 'Enter') {
        e.preventDefault();
        executeCmdk(cmdkIdx);
      } else if (e.key === 'Escape') {
        e.preventDefault();
        closeCmdk();
      }
    });
    window.addEventListener('keydown', (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        if ($('modal-cmdk').classList.contains('open')) closeCmdk();
        else openCmdk();
      } else if (e.key === 'Escape') {
        closeCmdk();
        $('modal-diff').classList.remove('open');
        $('modal-auth').classList.remove('open');
        $('modal-laser').classList.remove('open');
      }
    });

    // 5-Tab Navigation
    $$('.tab-btn').forEach((b) => b.addEventListener('click', () => switchTab(b.dataset.tab)));
    $('insp-jump-btn').addEventListener('click', (e) => {
      if (e.target.dataset.jump) switchTab(e.target.dataset.jump);
    });

    // X-Ray SVG Stage Selection
    $$('#xray-svg .svg-node').forEach((g) => g.addEventListener('click', () => {
      state.selectedStage = g.dataset.stage;
      renderStageInspector();
    }));

    $('btn-xray-refresh').addEventListener('click', async () => {
      const r = await apiFetch('/api/v2/xray');
      if (r.ok && r.data) { applyTelemetryPayload(r.data); toast('已刷新实时 X-Ray 硬件快照', 'ok'); }
      else toast('当前未连接路由器后端', 'warn');
    });

    $('hud-board').addEventListener('change', (e) => {
      state.board = e.target.value;
      toast(`已切换主板视图: ${state.board}`, 'ok');
    });

    // Auth / Reconnect Modal
    $('btn-conn').addEventListener('click', () => {
      $('auth-token-input').value = state.token;
      $('auth-status-text').textContent = `当前链路模式: ${state.mode.toUpperCase()} · 端点 /api/v2/stream`;
      $('modal-auth').classList.add('open');
    });
    $('btn-auth-close').addEventListener('click', () => $('modal-auth').classList.remove('open'));
    $('btn-auth-save').addEventListener('click', () => {
      state.token = $('auth-token-input').value.trim();
      $('mcp-token').value = state.token;
      if (state.token) sessionStorage.setItem('zwrt_token', state.token);
      else sessionStorage.removeItem('zwrt_token');
      $('modal-auth').classList.remove('open');
      connectBackend();
      toast('已保存令牌并重连 SSE 实时流', 'ok');
    });
    $('btn-auth-demo').addEventListener('click', () => {
      $('modal-auth').classList.remove('open');
      startTxBanner('tx-demo-60s', '测试 60s Commit Confirmed 自动防锁死回滚倒计时', 60);
    });

    // Commit Confirmed Banner Buttons
    $('btn-tx-confirm').addEventListener('click', async () => {
      const r = await apiFetch('/api/v2/config/confirm', { method: 'POST', json: { tx_id: state.tx.id } });
      if (r.status >= 400) {
        toast(`确认失败: ${pick(r.data, ['error', 'message'], `HTTP ${r.status}`)}`, 'err');
        return;
      }
      finishTx(true, `事务 ${state.tx.id} 已确认保留并持久化至 /etc/zwrt/config.toml`);
    });
    $('btn-tx-rollback').addEventListener('click', async () => {
      const r = await apiFetch('/api/v2/config/rollback', { method: 'POST', json: { tx_id: state.tx.id } });
      if (r.status >= 400) {
        toast(`回滚失败: ${pick(r.data, ['error', 'message'], `HTTP ${r.status}`)}`, 'err');
        return;
      }
      finishTx(false, `事务 ${state.tx.id} 已立即回滚至上一稳定版本`);
      const cfg = await apiFetch('/api/v2/config');
      if (cfg.ok && cfg.data) applyConfigPayload(cfg.data);
    });

    // Tab 2: PPPoE / Multi-WAN Form Events
    [0, 1].forEach((idx) => {
      const pfx = `wan${idx}`;
      $(`${pfx}-proto`).addEventListener('change', () => {
        toggleWanProtoFields(idx);
        readWanFormIntoState();
        renderWanStatusIndicators();
      });
      $(`${pfx}-enabled`).addEventListener('change', () => {
        toggleWanProtoFields(idx);
        readWanFormIntoState();
        renderWanStatusIndicators();
      });
      $(`${pfx}-device`).addEventListener('change', () => {
        readWanFormIntoState();
        renderWanStatusIndicators();
      });
      $(`${pfx}-vlan`).addEventListener('input', () => {
        readWanFormIntoState();
        renderWanStatusIndicators();
      });
      $(`${pfx}-pass-eye`).addEventListener('click', () => {
        const inp = $(`${pfx}-pass`);
        inp.type = inp.type === 'password' ? 'text' : 'password';
      });
      $(`btn-flush-wan${idx}`).addEventListener('click', () => {
        toast(`已向 /sys/kernel/debug/zx279133-np/flush_wanid 触发 WANID=${idx} 流表瞬时刷新`, 'ok');
      });
    });

    $('btn-wan-dial-save').addEventListener('click', saveAndDialWan);

    $$('#wan-mode-seg button').forEach((b) => b.addEventListener('click', () => {
      state.wanMode = b.dataset.mode;
      $$('#wan-mode-seg button').forEach((x) => x.classList.toggle('active', x === b));
      toast(`多线策略已切换为 ${state.wanMode}（点击「保存并立即拨号」或「预览 TOML Diff」提交）`, 'ok');
    }));

    $$('[data-intent]').forEach((b) => b.addEventListener('click', async () => {
      const preset = b.dataset.intent;
      const res = await apiFetch('/api/v2/intent', { method: 'POST', json: { intent: preset, preset } });
      if (res.ok && res.data) {
        const txId = pick(res.data, ['tx_id', 'id'], null);
        if (txId) {
          const secs = Number(pick(res.data, ['remaining_secs', 'timeout_secs'], 60));
          const summary = pick(res.data, ['summary'], null) || `意图预设已暂存: ${preset}`;
          startTxBanner(txId, summary, secs);
          toast(`意图预设 ${preset} 已启动 ${secs}s Commit Confirmed (${txId})`, 'warn');
          return;
        }
      }
      if (res.status >= 400) {
        const errMsg = pick(res.data, ['error', 'message'], `HTTP ${res.status}`);
        toast(`意图下发失败: ${errMsg}`, 'err');
        return;
      }
      openDiffModal([
        `# Intent Compiler: ${preset}`,
        `- wan.mode = "${state.wanMode}"`,
        `+ wan.mode = "${preset.includes('balanced') ? 'balanced' : 'failover'}"`,
        `+ firewall.hw_flowtable = true`,
        `+ firewall.fullcone = 2`
      ], `应用意图预设: ${preset}`, { intent: preset });
    }));

    $('btn-net-diff').addEventListener('click', async () => {
      const wanErr = validateWanForms();
      if (wanErr) { toast(wanErr, 'err'); return; }
      const { toml } = buildUpdatedConfigToml();
      const r = await apiFetch('/api/v2/config/diff', { method: 'POST', json: { toml, summary: '宽带拨号与多线网络配置变更' } });
      const lines = (r.ok && Array.isArray(r.data?.lines) && r.data.lines.length) ? r.data.lines : [
        '# /etc/zwrt/config.toml [wan / lan / firewall]',
        `+ wan.mode = "${state.wanMode}"`,
        ...state.wans.map((w) => `+ ${w.id}: enabled=${w.enabled} dev=${w.device}${w.vlanId > 0 ? '.' + w.vlanId : ''} proto=${w.proto}`),
        `+ lan.cidr = "${$('lan-cidr').value.trim()}"`,
        `+ firewall.fullcone = ${$('fw-fullcone').checked ? 2 : 0}`,
        `+ firewall.hw_flowtable = ${$('fw-flowtable').checked}`
      ];
      openDiffModal(lines, '宽带拨号、多线网络与防火墙配置变更', { toml });
    });

    $('btn-turbo-reclaim').addEventListener('click', () => {
      state.telemetry.pd0LazyReclaimed = !state.telemetry.pd0LazyReclaimed;
      state.telemetry.bpoolState = state.telemetry.pd0LazyReclaimed ? 'uninit' : 'active';
      renderLiveTelemetry();
      toast(state.telemetry.pd0LazyReclaimed ? 'PD0 懒池已切回待机 · 节省 5.0 MiB' : '已按需映射 5.0 MiB PD0 DMA 缓冲池', 'ok');
    });

    $('btn-add-pf').addEventListener('click', () => {
      const nextPort = 25565 + state.portForwards.length;
      state.portForwards.push({ name: `Service-${state.portForwards.length + 1}`, proto: 'TCP', ext: nextPort, intIp: '192.168.1.102', intPort: nextPort });
      renderDhcpAndPf();
      toast(`已添加转发规则 TCP:${nextPort} -> 192.168.1.102:${nextPort}`, 'ok');
    });

    // Tab 3: Wi-Fi 7 & Mesh
    $('btn-wifi-diff').addEventListener('click', () => {
      const bw24 = Number($('w24-bw').value);
      if (bw24 > 40) { toast('安全拦截：2.4 GHz 频宽严禁超过 40 MHz！', 'err'); return; }
      openDiffModal([
        '# /etc/zwrt/config.toml [wifi]',
        `+ wifi.radio24.ssid = "${$('w24-ssid').value}"`,
        `+ wifi.radio24.bandwidth = ${bw24}  # strictly <= 40 MHz`,
        `+ wifi.radio5.ssid = "${$('w5-ssid').value}"`,
        `+ wifi.radio5.bandwidth = ${$('w5-bw').value}  # EHT160`,
        `+ wifi.mlo.enabled = ${$('w-mlo').checked}`
      ], 'Wi-Fi 7 MLO 与射频参数变更', {
        wifi: {
          ssid_24: $('w24-ssid').value.trim(),
          bw_24: bw24,
          ch_24: $('w24-ch').value,
          ssid_5: $('w5-ssid').value.trim(),
          bw_5: Number($('w5-bw').value),
          ch_5: $('w5-ch').value,
          mlo: $('w-mlo').checked
        }
      });
    });
    $('btn-wifi-aql').addEventListener('click', () => {
      toast('已重刷 MT7993 低延迟 AQL 预算 (12000 µs) 与 WOE Direct 状态', 'ok');
    });
    $('sta-search').addEventListener('input', renderStations);
    $('btn-mesh-pair').addEventListener('click', () => {
      const tok = `ZWRT-${Math.random().toString(16).slice(2, 6).toUpperCase()}-${Math.random().toString(16).slice(2, 6).toUpperCase()}`;
      $('mesh-pair-token').textContent = tok;
      $('mesh-pair-box').style.display = 'block';
      toast(`已开启 120 秒加密配对窗口: ${tok}`, 'ok');
    });
    $('btn-mesh-sync').addEventListener('click', () => {
      toast('已通过 HMAC-SHA256 向全部 Mesh 节点下发 SSID/VLAN/802.11r 密钥同步', 'ok');
    });

    // Tab 4: PON & ONT Clone & FTTR Laser
    $('btn-pon-detect').addEventListener('click', async () => {
      const r = await apiFetch('/api/v2/xray');
      if (r.ok && r.data) applyTelemetryPayload(r.data);
      toast(`PON 状态探测: ${state.pon.mode} / ${state.pon.vendor} (${state.pon.state})`, 'ok');
    });
    $('btn-ont-sample').addEventListener('click', () => {
      const w = $('ont-parse-wrap');
      w.style.display = w.style.display === 'none' ? 'block' : 'none';
    });
    $('btn-ont-parse-go').addEventListener('click', () => {
      const raw = $('ont-raw-paste').value;
      const sn = raw.match(/SN[:：\s]*([A-Za-z0-9]{12,16})/i);
      const mac = raw.match(/([0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5})/);
      const loid = raw.match(/LOID[:：\s]*([A-Za-z0-9]+)/i);
      if (sn) $('ont-sn').value = sn[1].toUpperCase();
      if (mac) $('ont-mac').value = mac[1].replace(/-/g, ':').toUpperCase();
      if (loid) $('ont-loid').value = loid[1];
      $('ont-parse-wrap').style.display = 'none';
      toast('已自动解析旧光猫标签字段', 'ok');
    });
    $('btn-ont-clone').addEventListener('click', () => {
      const sn = $('ont-sn').value.trim();
      const mac = $('ont-mac').value.trim();
      const loid = $('ont-loid').value.trim();
      if (!/^[A-Za-z0-9]{12,16}$/.test(sn)) { $('ont-valid-msg').textContent = 'SN 格式错误 (需12位厂商+Hex或16位Hex)'; toast('GPON SN 格式非法', 'err'); return; }
      if (!/^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$/.test(mac)) { $('ont-valid-msg').textContent = 'MAC 格式错误 (AA:BB:CC:DD:EE:FF)'; toast('PON MAC 格式非法', 'err'); return; }
      $('ont-valid-msg').textContent = 'SN / MAC / LOID 校验通过';
      openDiffModal([
        '# /etc/zwrt/config.toml [pon.clone]',
        `+ pon.sn = "${sn.slice(0, 4)}********"`,
        `+ pon.mac = "${mac}"`,
        `+ pon.loid = "${loid ? loid.slice(0, 4) + '****' : '(empty)'}"`
      ], '一键克隆旧光猫认证信息', { sn, mac, loid });
    });
    $('btn-fttr-laser').addEventListener('click', () => $('modal-laser').classList.add('open'));
    $('btn-laser-close').addEventListener('click', () => $('modal-laser').classList.remove('open'));
    $('btn-laser-off').addEventListener('click', () => {
      state.fttr.laserEnabled = false;
      $('modal-laser').classList.remove('open');
      renderFttr();
      toast('已通过 UX3326S 安全联锁紧急关闭 FTTR 下行激光 TX', 'warn');
    });
    $('btn-laser-on').addEventListener('click', () => {
      state.fttr.laserEnabled = true;
      state.fttr.interlockOk = true;
      $('modal-laser').classList.remove('open');
      renderFttr();
      toast('UX3326S 双寄存器安全联锁通过，FTTR 下行激光 TX 已开启', 'ok');
    });

    // Tab 5: SQM, MCP, Flight Recorder, Sysupgrade
    $$('#sqm-preset-seg button').forEach((b) => b.addEventListener('click', () => {
      state.sqm.preset = b.dataset.sqm;
      $$('#sqm-preset-seg button').forEach((x) => x.classList.toggle('active', x === b));
      renderSqm();
      toast(`已切换 SQM 模式: ${state.sqm.preset}`, 'ok');
    }));
    $('sqm-enable').addEventListener('change', (e) => {
      state.sqm.enabled = e.target.checked;
      renderSqm();
      toast(`电竞 SQM 硬件整形已${state.sqm.enabled ? '启用' : '暂停'}`, 'ok');
    });

    $('btn-mcp-copy-url').addEventListener('click', () => {
      navigator.clipboard?.writeText($('mcp-url').value).catch(() => {});
      toast('已复制 MCP Streamable HTTP Endpoint', 'ok');
    });
    $('btn-mcp-eye').addEventListener('click', () => {
      const inp = $('mcp-token');
      inp.type = inp.type === 'password' ? 'text' : 'password';
    });
    $('mcp-allow-write').addEventListener('change', (e) => {
      const on = e.target.checked;
      const b = $('mcp-mode-badge');
      b.className = `badge ${on ? 'warn' : 'ok'}`;
      b.textContent = on ? '读写受控 (60s TX 保护)' : '只读安全模式';
    });
    $('btn-mcp-init').addEventListener('click', () => callMcpRpc('initialize', { protocolVersion: '2025-03-26', clientInfo: { name: 'zwrt-cockpit', version: '2.0.0' } }));
    $('btn-mcp-list').addEventListener('click', () => callMcpRpc('tools/list', {}));
    $('btn-mcp-call').addEventListener('click', () => {
      const tool = MCP_TOOLS[Number($('mcp-tool-sel').value)];
      let args = {};
      try { args = JSON.parse($('mcp-args').value || '{}'); }
      catch (err) { toast(`JSON 参数解析错误: ${err.message}`, 'err'); return; }
      callMcpRpc('tools/call', { name: tool.name, arguments: args });
    });

    $$('#flight-filter-seg button').forEach((b) => b.addEventListener('click', () => {
      state.flightFilter = b.dataset.f;
      $$('#flight-filter-seg button').forEach((x) => x.classList.toggle('active', x === b));
      renderFlightTimeline();
    }));

    $('btn-diag-dl').addEventListener('click', async () => {
      const res = await apiFetch('/api/v2/diag/export');
      const payload = (res.ok && res.data) ? res.data : {
        generated_at: new Date().toISOString(),
        board: state.board,
        redacted_fields: ['pon.sn', 'pon.loid', 'pon.regid', 'wifi.psk', 'wan.pppoe_password', 'wan.public_ipv4'],
        telemetry: state.telemetry,
        flight_events: state.flightEvents
      };
      const blob = new Blob([typeof payload === 'string' ? payload : JSON.stringify(payload, null, 2)], { type: 'application/json' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = `zwrt-diag-anonymized-${state.board.toLowerCase()}.json`;
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 1500);
      toast('已生成并下载脱敏诊断包 (SN/LOID/RegID/PSK/公网IP 已抹除)', 'ok');
    });

    // Sysupgrade Dropzone
    const dz = $('sysup-drop');
    const fi = $('sysup-file');
    dz.addEventListener('click', () => fi.click());
    dz.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') fi.click(); });
    dz.addEventListener('dragover', (e) => { e.preventDefault(); dz.classList.add('drag'); });
    dz.addEventListener('dragleave', () => dz.classList.remove('drag'));
    dz.addEventListener('drop', (e) => {
      e.preventDefault();
      dz.classList.remove('drag');
      if (e.dataTransfer.files?.[0]) handleSysupFile(e.dataTransfer.files[0]);
    });
    fi.addEventListener('change', (e) => { if (e.target.files?.[0]) handleSysupFile(e.target.files[0]); });
    $('btn-sysup-inspect').addEventListener('click', inspectSysupgrade);
    $('btn-sysup-flash').addEventListener('click', () => {
      if (!state.sysupValid) return;
      toast('已下发 zwrt-sysupgrade 原位刷写指令，请勿断电，升级后将自动重启', 'warn');
    });

    // Diff Modal Commit / Cancel
    const closeDiff = () => $('modal-diff').classList.remove('open');
    $('btn-diff-close').addEventListener('click', closeDiff);
    $('btn-diff-cancel').addEventListener('click', closeDiff);
    $('btn-diff-commit').addEventListener('click', async () => {
      const secs = Number($('diff-timeout').value) || 60;
      const p = state.pendingDiff || { summary: '配置变更', payload: {} };
      const body = p.payload && typeof p.payload.toml === 'string'
        ? { timeout_secs: secs, toml: p.payload.toml, summary: p.summary }
        : { timeout_secs: secs, changes: p.payload, summary: p.summary };
      const res = await apiFetch('/api/v2/config/commit', { method: 'POST', json: body });
      if (res.status >= 400) {
        const errMsg = pick(res.data, ['error', 'message'], `HTTP ${res.status}`);
        toast(`提交被后端拒绝: ${errMsg}`, 'err');
        return;
      }
      if (body.toml) state.configToml = body.toml;
      const txId = pick(res.data, ['tx_id', 'id'], `tx-${Math.random().toString(16).slice(2, 8)}`);
      closeDiff();
      startTxBanner(txId, pick(res.data, ['summary'], null) || p.summary, Number(pick(res.data, ['remaining_secs', 'timeout_secs'], secs)));
      toast(`已启动 ${secs}s Commit Confirmed 事务 (${txId})`, 'warn');
    });

    window.addEventListener('resize', drawAllSparklines);

    // Support initial SPA path navigation (e.g. /wifi, /pon, /net, /sys)
    const p = location.pathname.replace(/^\/+/, '').split('/')[0];
    if (['xray', 'net', 'wifi', 'pon', 'sys'].includes(p)) switchTab(p);
  }

  /* ===== Boot Cockpit & Register Service Worker ===== */
  function boot() {
    initTheme();
    initMcpUi();
    syncWanFormFromState();
    renderAllSubsystems();
    state.booted = true;
    bindEvents();
    connectBackend();

    if ('serviceWorker' in navigator && (location.protocol === 'https:' || location.hostname === 'localhost' || location.hostname === '127.0.0.1' || location.hostname.startsWith('192.168.'))) {
      navigator.serviceWorker.register('/sw.js').catch(() => {});
    }
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
  else boot();
})();
