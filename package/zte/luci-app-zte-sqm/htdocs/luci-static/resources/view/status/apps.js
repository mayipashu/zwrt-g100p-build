'use strict';
'require view';
'require dom';
'require fs';
'require poll';

var STYLE_ID = 'zsa-status-apps-style-v1';
var SVG_NS = 'http://www.w3.org/2000/svg';
var SQM_CTL = '/usr/sbin/sqm-npu-ctl';
var ICON_PACK_BASE = '/luci-static/resources/zte-app-icons';

var CAT_META = {
	0:  { name: '其他流量', color: '#94a3b8', tone: 'muted',  icon: 'spark' },
	1:  { name: '游戏对战', color: '#8b5cf6', tone: 'violet', icon: 'gamepad' },
	2:  { name: '实时通话', color: '#0ea5e9', tone: 'info',   icon: 'phone' },
	3:  { name: '直播互动', color: '#ec4899', tone: 'pink',   icon: 'broadcast' },
	4:  { name: '影音流媒', color: '#f97316', tone: 'warn',   icon: 'video' },
	5:  { name: '社交通讯', color: '#10b981', tone: 'ok',     icon: 'chat' },
	6:  { name: '网页资讯', color: '#3b82f6', tone: 'info',   icon: 'globe' },
	7:  { name: '办公协作', color: '#6366f1', tone: 'violet', icon: 'briefcase' },
	8:  { name: '云盘同步', color: '#14b8a6', tone: 'ok',     icon: 'cloud' },
	9:  { name: '高速下载', color: '#eab308', tone: 'warn',   icon: 'download' },
	10: { name: '代理隧道', color: '#a855f7', tone: 'violet', icon: 'shield' },
	11: { name: 'P2P雷区',  color: '#ef4444', tone: 'err',    icon: 'p2p' },
	12: { name: '系统控制', color: '#64748b', tone: 'muted',  icon: 'cpu' }
};

var APP_ICON_PATHS = {
	gamepad:   ['M6 11h4M8 9v4', 'M15 12h.01M18 10h.01', 'M17.32 5H6.68a4 4 0 0 0-3.978 3.59c-.006.052-.01.101-.017.152C2.604 9.416 2 14.456 2 16a3 3 0 0 0 3 3c1 0 1.5-.5 2-1l1.414-1.414A2 2 0 0 1 9.828 16h4.344a2 2 0 0 1 1.414.586L17 18c.5.5 1 1 2 1a3 3 0 0 0 3-3c0-1.545-.604-6.584-.685-7.258-.007-.05-.011-.1-.017-.151A4 4 0 0 0 17.32 5z'],
	phone:     ['M22 16.92v3a2 2 0 0 1-2.18 2 19.79 19.79 0 0 1-8.63-3.07 19.5 19.5 0 0 1-6-6 19.79 19.79 0 0 1-3.07-8.67A2 2 0 0 1 4.11 2h3a2 2 0 0 1 2 1.72c.127.96.361 1.903.7 2.81a2 2 0 0 1-.45 2.11L8.09 9.91a16 16 0 0 0 6 6l1.27-1.27a2 2 0 0 1 2.11-.45c.907.339 1.85.573 2.81.7A2 2 0 0 1 22 16.92z'],
	broadcast: ['M4.9 19.1C1 15.2 1 8.8 4.9 4.9', 'M7.8 16.2c-2.3-2.3-2.3-6.1 0-8.5', 'M16.2 7.8c2.3 2.3 2.3 6.1 0 8.5', 'M19.1 4.9C23 8.8 23 15.1 19.1 19', 'M12 12m-2 0a2 2 0 1 0 4 0a2 2 0 1 0-4 0'],
	video:     ['M2 6a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V6z', 'M10 9l5 3-5 3V9z'],
	play:      ['M6 4l14 8-14 8V4z'],
	music:     ['M9 18V5l12-2v13', 'M6 18m-3 0a3 3 0 1 0 6 0a3 3 0 1 0-6 0', 'M18 16m-3 0a3 3 0 1 0 6 0a3 3 0 1 0-6 0'],
	chat:      ['M21 11.5a8.38 8.38 0 0 1-.9 3.8 8.5 8.5 0 0 1-7.6 4.7 8.38 8.38 0 0 1-3.8-.9L3 21l1.9-5.7a8.38 8.38 0 0 1-.9-3.8 8.5 8.5 0 0 1 4.7-7.6 8.38 8.38 0 0 1 3.8-.9h.5a8.48 8.48 0 0 1 8 8v.5z'],
	globe:     ['M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20z', 'M2 12h20', 'M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z'],
	briefcase: ['M16 20V4a2 2 0 0 0-2-2h-4a2 2 0 0 0-2 2v16', 'M2 9a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V9z'],
	cloud:     ['M17.5 19H9a7 7 0 1 1 6.71-9h1.79a4.5 4.5 0 1 1 0 9z'],
	download:  ['M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4', 'M7 10l5 5 5-5', 'M12 15V3'],
	shield:    ['M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z', 'M9 12l2 2 4-4'],
	p2p:       ['M18 5m-3 0a3 3 0 1 0 6 0a3 3 0 1 0-6 0', 'M6 12m-3 0a3 3 0 1 0 6 0a3 3 0 1 0-6 0', 'M18 19m-3 0a3 3 0 1 0 6 0a3 3 0 1 0-6 0', 'M8.59 13.51l6.83 3.98', 'M15.41 6.51l-6.82 3.98'],
	cpu:       ['M5 5h14v14H5z', 'M9 9h6v6H9z', 'M9 1v4M15 1v4M9 19v4M15 19v4M1 9h4M1 15h4M19 9h4M19 15h4'],
	spark:     ['M12 3l2.2 6.2L20 12l-5.8 2.8L12 21l-2.2-6.2L4 12l5.8-2.8L12 3z'],
	activity:  ['M22 12h-4l-3 9L9 3l-3 9H2']
};

var BRAND_RULES = [
	{ re: /英雄联盟|lolm|\blol\b/i,               bg: '#1D4ED8', fg: '#FDE047', glyph: 'LOL' },
	{ re: /王者荣耀/i,                              bg: '#D97706', fg: '#FFFFFF', glyph: '王者' },
	{ re: /和平精英|pubg/i,                         bg: '#15803D', fg: '#FFFFFF', glyph: '和平' },
	{ re: /三角洲/i,                                bg: '#0F766E', fg: '#FFFFFF', glyph: 'Δ' },
	{ re: /暗区突围/i,                              bg: '#334155', fg: '#FBBF24', glyph: '暗区' },
	{ re: /金铲铲/i,                                bg: '#B45309', fg: '#FEF3C7', glyph: '铲' },
	{ re: /使命召唤|codm/i,                         bg: '#1E293B', fg: '#FFFFFF', glyph: 'COD' },
	{ re: /穿越火线|\bcf\b/i,                       bg: '#B91C1C', fg: '#FFFFFF', glyph: 'CF' },
	{ re: /永劫无间/i,                              bg: '#991B1B', fg: '#FEF2F2', glyph: '永劫' },
	{ re: /蛋仔派对/i,                              bg: '#FACC15', fg: '#1C1917', glyph: '蛋仔' },
	{ re: /第五人格/i,                              bg: '#4C1D95', fg: '#FFFFFF', glyph: 'V' },
	{ re: /燕云十六声/i,                            bg: '#0E7490', fg: '#FFFFFF', glyph: '燕云' },
	{ re: /原神|genshin/i,                          bg: '#4F46E5', fg: '#FFFFFF', glyph: '原神' },
	{ re: /星穹铁道|崩坏/i,                         bg: '#3730A3', fg: '#E0E7FF', glyph: '星穹' },
	{ re: /绝区零|zenless/i,                        bg: '#18181B', fg: '#FACC15', glyph: 'ZZZ' },
	{ re: /鸣潮/i,                                  bg: '#0369A1', fg: '#FFFFFF', glyph: '鸣潮' },
	{ re: /无畏契约|valorant/i,                     bg: '#FF4655', fg: '#FFFFFF', glyph: 'VAL' },
	{ re: /apex/i,                                  bg: '#DA292A', fg: '#FFFFFF', glyph: 'APX' },
	{ re: /暴雪|战网|blizzard/i,                    bg: '#0074E0', fg: '#FFFFFF', glyph: 'BN' },
	{ re: /steam下载/i,                             bg: '#2A475E', fg: '#66C0F4', icon: 'download' },
	{ re: /steam/i,                                 bg: '#1B2838', fg: '#FFFFFF', glyph: 'ST' },
	{ re: /腾讯竞技|国际竞技/i,                     bg: '#2563EB', fg: '#FFFFFF', icon: 'gamepad' },
	{ re: /企业微信|wework/i,                       bg: '#2B7CF6', fg: '#FFFFFF', glyph: '企微' },
	{ re: /微信|wechat/i,                           bg: '#07C160', fg: '#FFFFFF', icon: 'chat' },
	{ re: /qq音乐/i,                                bg: '#31C27C', fg: '#FFFFFF', icon: 'music' },
	{ re: /\bqq\b|^qq$/i,                           bg: '#12B7F5', fg: '#FFFFFF', glyph: 'QQ' },
	{ re: /小红书/i,                                bg: '#FF2442', fg: '#FFFFFF', glyph: '红书' },
	{ re: /微博|weibo/i,                            bg: '#E6162D', fg: '#FFFFFF', glyph: '微博' },
	{ re: /telegram/i,                              bg: '#229ED9', fg: '#FFFFFF', glyph: 'TG' },
	{ re: /discord/i,                               bg: '#5865F2', fg: '#FFFFFF', glyph: 'DC' },
	{ re: /twitter|\bx\/|x\.com/i,                  bg: '#0F1419', fg: '#FFFFFF', glyph: 'X' },
	{ re: /whatsapp/i,                              bg: '#25D366', fg: '#FFFFFF', glyph: 'WA' },
	{ re: /instagram/i,                             bg: '#E1306C', fg: '#FFFFFF', glyph: 'IG' },
	{ re: /facebook/i,                              bg: '#1877F2', fg: '#FFFFFF', glyph: 'f' },
	{ re: /抖音|tiktok/i,                           bg: '#161823', fg: '#FE2C55', icon: 'music' },
	{ re: /快手/i,                                  bg: '#FF4906', fg: '#FFFFFF', glyph: '快' },
	{ re: /哔哩哔哩直播/i,                          bg: '#EC4899', fg: '#FFFFFF', icon: 'broadcast' },
	{ re: /哔哩哔哩|bilibili|b站/i,                 bg: '#FB7299', fg: '#FFFFFF', glyph: 'B站' },
	{ re: /腾讯视频/i,                              bg: '#007AFF', fg: '#FFFFFF', icon: 'play' },
	{ re: /爱奇艺|iqiyi/i,                          bg: '#00BE06', fg: '#FFFFFF', glyph: '奇艺' },
	{ re: /优酷/i,                                  bg: '#0099FF', fg: '#FFFFFF', glyph: '优酷' },
	{ re: /芒果/i,                                  bg: '#FF6B00', fg: '#FFFFFF', glyph: '芒果' },
	{ re: /西瓜视频/i,                              bg: '#F53F3F', fg: '#FFFFFF', glyph: '西瓜' },
	{ re: /youtube/i,                               bg: '#FF0000', fg: '#FFFFFF', icon: 'play' },
	{ re: /netflix/i,                               bg: '#E50914', fg: '#FFFFFF', glyph: 'N' },
	{ re: /网易云音乐/i,                            bg: '#C20C0C', fg: '#FFFFFF', icon: 'music' },
	{ re: /酷狗/i,                                  bg: '#0084FF', fg: '#FFFFFF', glyph: '酷狗' },
	{ re: /spotify/i,                               bg: '#1DB954', fg: '#FFFFFF', icon: 'music' },
	{ re: /喜马拉雅/i,                              bg: '#F86442', fg: '#FFFFFF', glyph: '喜马' },
	{ re: /apple\s*music/i,                         bg: '#FA243C', fg: '#FFFFFF', icon: 'music' },
	{ re: /虎牙/i,                                  bg: '#FF8800', fg: '#FFFFFF', glyph: '虎牙' },
	{ re: /斗鱼/i,                                  bg: '#FF5D23', fg: '#FFFFFF', glyph: '斗鱼' },
	{ re: /twitch/i,                                bg: '#9146FF', fg: '#FFFFFF', glyph: 'TW' },
	{ re: /飞书|feishu|lark/i,                      bg: '#3370FF', fg: '#FFFFFF', glyph: '飞书' },
	{ re: /钉钉|dingtalk/i,                         bg: '#0089FF', fg: '#FFFFFF', glyph: '钉' },
	{ re: /腾讯会议/i,                              bg: '#006EFF', fg: '#FFFFFF', glyph: '会议' },
	{ re: /腾讯文档/i,                              bg: '#1E6FFF', fg: '#FFFFFF', glyph: '文档' },
	{ re: /zoom/i,                                  bg: '#2D8CFF', fg: '#FFFFFF', glyph: 'ZM' },
	{ re: /teams/i,                                 bg: '#6264A7', fg: '#FFFFFF', glyph: 'TM' },
	{ re: /wps/i,                                   bg: '#F43F5E', fg: '#FFFFFF', glyph: 'WPS' },
	{ re: /剪映|capcut/i,                           bg: '#111827', fg: '#FFFFFF', glyph: '剪映' },
	{ re: /github/i,                                bg: '#24292F', fg: '#FFFFFF', glyph: 'GH' },
	{ re: /chatgpt|openai/i,                        bg: '#10A37F', fg: '#FFFFFF', glyph: 'GPT' },
	{ re: /claude|anthropic/i,                      bg: '#D97757', fg: '#FFFFFF', glyph: 'AI' },
	{ re: /deepseek/i,                              bg: '#4D6BFE', fg: '#FFFFFF', glyph: 'DS' },
	{ re: /豆包/i,                                  bg: '#3B82F6', fg: '#FFFFFF', glyph: '豆包' },
	{ re: /notion/i,                                bg: '#1F2937', fg: '#FFFFFF', glyph: 'N' },
	{ re: /gemini|google/i,                         bg: '#4285F4', fg: '#FFFFFF', glyph: 'G' },
	{ re: /淘宝|天猫/i,                             bg: '#FF5000', fg: '#FFFFFF', glyph: '淘' },
	{ re: /闲鱼/i,                                  bg: '#FFCC00', fg: '#1C1917', glyph: '闲鱼' },
	{ re: /京东|\bjd\b/i,                           bg: '#E1251B', fg: '#FFFFFF', glyph: '京东' },
	{ re: /拼多多/i,                                bg: '#E02E24', fg: '#FFFFFF', glyph: '拼' },
	{ re: /美团|大众点评/i,                         bg: '#FFD100', fg: '#1C1917', glyph: '美团' },
	{ re: /饿了么/i,                                bg: '#0085FF', fg: '#FFFFFF', glyph: '饿' },
	{ re: /支付宝|alipay/i,                         bg: '#1677FF', fg: '#FFFFFF', glyph: '支' },
	{ re: /高德/i,                                  bg: '#1D9BF0', fg: '#FFFFFF', glyph: '高德' },
	{ re: /百度地图/i,                              bg: '#2932E1', fg: '#FFFFFF', glyph: '地图' },
	{ re: /百度网盘/i,                              bg: '#06A7FF', fg: '#FFFFFF', icon: 'cloud' },
	{ re: /百度/i,                                  bg: '#2932E1', fg: '#FFFFFF', glyph: '度' },
	{ re: /知乎/i,                                  bg: '#0084FF', fg: '#FFFFFF', glyph: '知' },
	{ re: /豆瓣/i,                                  bg: '#007722', fg: '#FFFFFF', glyph: '豆' },
	{ re: /今日头条/i,                              bg: '#F85959', fg: '#FFFFFF', glyph: '头条' },
	{ re: /携程/i,                                  bg: '#2577E3', fg: '#FFFFFF', glyph: '携程' },
	{ re: /12306|铁路/i,                            bg: '#1E88E5', fg: '#FFFFFF', glyph: '铁' },
	{ re: /滴滴/i,                                  bg: '#FF7A00', fg: '#FFFFFF', glyph: '滴滴' },
	{ re: /app\s*store/i,                           bg: '#0D96F6', fg: '#FFFFFF', icon: 'download' },
	{ re: /icloud/i,                                bg: '#0EA5E9', fg: '#FFFFFF', icon: 'cloud' },
	{ re: /apple|苹果/i,                            bg: '#1E293B', fg: '#FFFFFF', glyph: 'AP' },
	{ re: /小米|miui/i,                             bg: '#FF6900', fg: '#FFFFFF', glyph: 'MI' },
	{ re: /华为/i,                                  bg: '#CF0A2C', fg: '#FFFFFF', glyph: '华为' },
	{ re: /reddit/i,                                bg: '#FF4500', fg: '#FFFFFF', glyph: 'r/' },
	{ re: /阿里云盘/i,                              bg: '#6366F1', fg: '#FFFFFF', icon: 'cloud' },
	{ re: /夸克/i,                                  bg: '#4F46E5', fg: '#FFFFFF', glyph: '夸' },
	{ re: /123云盘/i,                               bg: '#2563EB', fg: '#FFFFFF', glyph: '123' },
	{ re: /onedrive/i,                              bg: '#0078D4', fg: '#FFFFFF', icon: 'cloud' },
	{ re: /群晖|synology/i,                         bg: '#2563EB', fg: '#FFFFFF', glyph: 'NAS' },
	{ re: /windows/i,                               bg: '#0078D4', fg: '#FFFFFF', icon: 'download' },
	{ re: /迅雷/i,                                  bg: '#0086F6', fg: '#FFFFFF', glyph: '迅' },
	{ re: /bittorrent|p2p|pcdn|mcdn|电驴|bt下载/i,  bg: '#EF4444', fg: '#FFFFFF', icon: 'p2p' },
	{ re: /代理|vpn|clash|wireguard|隧道/i,         bg: '#9333EA', fg: '#FFFFFF', icon: 'shield' }
];

var FALLBACK_PALETTE = [
	'#3B82F6', '#8B5CF6', '#10B981', '#F97316', '#EC4899',
	'#0EA5E9', '#6366F1', '#14B8A6', '#EAB308', '#EF4444'
];

var DEVICE_ICON_META = {
	tablet:  { color: '#6366f1', paths: ['M4 3a2 2 0 0 1 2-2h12a2 2 0 0 1 2 2v18a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V3z', 'M12 18h.01'] },
	phone:   { color: '#2563eb', paths: ['M6 2a2 2 0 0 1 2-2h8a2 2 0 0 1 2 2v20a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2V2z', 'M12 18h.01'] },
	laptop:  { color: '#7c3aed', paths: ['M4 5a2 2 0 0 1 2-2h12a2 2 0 0 1 2 2v11H4V5z', 'M2 19h20'] },
	desktop: { color: '#0284c7', paths: ['M3 4a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V4z', 'M8 21h8', 'M12 17v4'] },
	nas:     { color: '#0d9488', paths: ['M3 4a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V4z', 'M3 15a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-5z', 'M7 6.5h.01', 'M7 17.5h.01'] },
	tv:      { color: '#ea580c', paths: ['M3 6a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V6z', 'M8 21h8'] },
	console: { color: '#9333ea', paths: APP_ICON_PATHS.gamepad },
	iot:     { color: '#059669', paths: ['M5 12.55a11 11 0 0 1 14.08 0', 'M8.53 16.11a6 6 0 0 1 6.95 0', 'M12 20h.01', 'M2 8.82a15 15 0 0 1 20 0'] },
	generic: { color: '#64748b', paths: ['M5 5h14v10H5z', 'M9 19h6', 'M12 15v4'] }
};

var SCOPED_CSS = [
	'.zsa-page,.zsa-page *{box-sizing:border-box;}',
	'.zsa-page h2.zsa-title{margin:0 !important;padding:0 !important;border:none !important;line-height:1.3 !important;}',
	'.zsa-page button.zsa-chip,.zsa-page button.zsa-link,.zsa-page button.zsa-seg-btn{box-shadow:none !important;min-height:0 !important;height:auto !important;margin:0 !important;text-transform:none !important;letter-spacing:normal !important;}',
	'.zsa-page input.zsa-search{height:auto !important;min-height:0 !important;margin:0 !important;box-shadow:none !important;width:auto !important;}',
	'.zsa-page table.zsa-table,.zsa-page table.zsa-mini-table{width:100% !important;box-shadow:none !important;border-spacing:0 !important;}',
	'.zsa-page{--zsa-bg:#ffffff;--zsa-soft:#f5f6fa;--zsa-hover:#eceff7;--zsa-line:#e4e8f0;--zsa-line-strong:#cbd5e1;--zsa-ink:#1c253b;--zsa-ink2:#334155;--zsa-muted:#626e83;--zsa-accent:#5968d6;--zsa-shadow:0 8px 28px rgba(35,50,81,0.04);--zsa-ok:#15803d;--zsa-ok-bg:#ecfdf5;--zsa-ok-bd:#a7f3d0;--zsa-info:#0369a1;--zsa-info-bg:#f0f9ff;--zsa-info-bd:#bae6fd;--zsa-warn:#b45309;--zsa-warn-bg:#fffbeb;--zsa-warn-bd:#fde68a;--zsa-err:#b91c1c;--zsa-err-bg:#fef2f2;--zsa-err-bd:#fecaca;--zsa-violet:#6d28d9;--zsa-violet-bg:#f5f3ff;--zsa-violet-bd:#ddd6fe;--zsa-pink:#be185d;--zsa-pink-bg:#fdf2f8;--zsa-pink-bd:#fbcfe8;background:var(--zsa-bg);border:1px solid var(--zsa-line);border-radius:15px;padding:20px 22px;box-shadow:var(--zsa-shadow);color:var(--zsa-ink);font-size:13px;line-height:1.45;font-family:-apple-system,BlinkMacSystemFont,"SF Pro Text","Inter","PingFang SC","Helvetica Neue",sans-serif;}',
	'.zsa-page[data-zsa-dark="1"],body[theme="dark"] .zsa-page,body[data-theme="dark"] .zsa-page,[data-darkmode="true"] .zsa-page,html.dark body .zsa-page{--zsa-bg:#222630;--zsa-soft:#2b303c;--zsa-hover:#343b4a;--zsa-line:rgba(255,255,255,0.1);--zsa-line-strong:rgba(255,255,255,0.22);--zsa-ink:#edf0f7;--zsa-ink2:#cbd5e1;--zsa-muted:#9fb0c8;--zsa-accent:#91b0ff;--zsa-shadow:0 8px 28px rgba(0,0,0,0.24);--zsa-ok:#4ade80;--zsa-ok-bg:rgba(34,197,94,0.16);--zsa-ok-bd:rgba(34,197,94,0.34);--zsa-info:#38bdf8;--zsa-info-bg:rgba(56,189,248,0.16);--zsa-info-bd:rgba(56,189,248,0.34);--zsa-warn:#fbbf24;--zsa-warn-bg:rgba(245,158,11,0.16);--zsa-warn-bd:rgba(245,158,11,0.34);--zsa-err:#f87171;--zsa-err-bg:rgba(239,68,68,0.16);--zsa-err-bd:rgba(239,68,68,0.36);--zsa-violet:#a78bfa;--zsa-violet-bg:rgba(139,92,246,0.18);--zsa-violet-bd:rgba(139,92,246,0.36);--zsa-pink:#f472b6;--zsa-pink-bg:rgba(236,72,153,0.16);--zsa-pink-bd:rgba(236,72,153,0.36);}',
	'.zsa-header{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin-bottom:16px;}',
	'.zsa-title-wrap{display:flex;align-items:center;gap:10px;min-width:0;}',
	'.zsa-title-icon{width:32px;height:32px;border-radius:10px;display:inline-flex;align-items:center;justify-content:center;background:var(--zsa-violet-bg);color:var(--zsa-violet);border:1px solid var(--zsa-violet-bd);flex:none;}',
	'.zsa-title{font-size:17px;font-weight:750;color:var(--zsa-ink);letter-spacing:-0.01em;}',
	'.zsa-header-actions{display:flex;align-items:center;gap:8px;flex-wrap:wrap;}',
	'.zsa-kpis{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px;margin-bottom:14px;}',
	'@media (max-width:960px){.zsa-kpis{grid-template-columns:repeat(2,minmax(0,1fr));}}',
	'@media (max-width:560px){.zsa-kpis{grid-template-columns:1fr;}}',
	'.zsa-kpi{background:var(--zsa-soft);border:1px solid var(--zsa-line);border-radius:12px;padding:11px 13px;min-width:0;}',
	'.zsa-kpi-label{font-size:11.5px;font-weight:600;color:var(--zsa-muted);margin-bottom:4px;}',
	'.zsa-kpi-val{font-size:17px;font-weight:750;color:var(--zsa-ink);font-variant-numeric:tabular-nums;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;}',
	'.zsa-kpi-sub{font-size:11px;color:var(--zsa-muted);margin-top:2px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;font-variant-numeric:tabular-nums;}',
	'.zsa-wall-wrap{margin-bottom:14px;}',
	'.zsa-section-head{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:9px;flex-wrap:wrap;}',
	'.zsa-section-title{font-size:13px;font-weight:750;color:var(--zsa-ink);display:inline-flex;align-items:center;gap:7px;}',
	'.zsa-section-sub{font-size:11px;color:var(--zsa-muted);}',
	'.zsa-wall-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));gap:9px;}',
	'.zsa-app-card{display:flex;flex-direction:column;gap:7px;padding:10px 12px;border-radius:12px;border:1px solid var(--zsa-line);background:var(--zsa-soft);cursor:pointer;transition:border-color .14s ease,background .14s ease;min-width:0;}',
	'.zsa-app-card:hover{border-color:var(--zsa-line-strong);background:var(--zsa-hover);}',
	'.zsa-app-card.is-selected{background:var(--zsa-bg);border-color:var(--zsa-accent);box-shadow:0 0 0 1px var(--zsa-accent) inset;}',
	'.zsa-app-card.is-live{border-color:var(--zsa-ok-bd);}',
	'.zsa-app-card-top{display:flex;align-items:center;gap:9px;min-width:0;}',
	'.zsa-app-card-main{flex:1 1 auto;min-width:0;}',
	'.zsa-app-card-name{font-size:12.5px;font-weight:700;color:var(--zsa-ink);display:flex;align-items:center;gap:5px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;}',
	'.zsa-app-card-devs{font-size:11px;color:var(--zsa-muted);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;margin-top:2px;}',
	'.zsa-app-card-foot{display:flex;align-items:center;justify-content:space-between;gap:6px;font-size:11px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-variant-numeric:tabular-nums;}',
	'.zsa-app-card-dur{color:var(--zsa-muted);}',
	'.zsa-app-card-bytes{color:var(--zsa-ink);font-weight:700;}',
	'.zsa-ico-sprite{display:inline-block;flex:none;background-repeat:no-repeat;box-shadow:0 1px 4px rgba(15,23,42,0.14);}',
	'.zsa-brand-ico{display:inline-flex;align-items:center;justify-content:center;flex:none;font-weight:800;letter-spacing:-0.03em;line-height:1;user-select:none;box-shadow:0 1px 3px rgba(0,0,0,0.12);}',
	'.zsa-charts{display:grid;grid-template-columns:minmax(290px,0.98fr) minmax(0,1.32fr);gap:12px;margin-bottom:14px;}',
	'@media (max-width:980px){.zsa-charts{grid-template-columns:1fr;}}',
	'.zsa-chart-box{background:var(--zsa-soft);border:1px solid var(--zsa-line);border-radius:12px;padding:14px 16px;min-width:0;}',
	'.zsa-chart-head{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:10px;flex-wrap:wrap;}',
	'.zsa-chart-title{font-size:13px;font-weight:750;color:var(--zsa-ink);}',
	'.zsa-chart-hint{font-size:11px;color:var(--zsa-muted);}',
	'.zsa-seg{display:inline-flex;padding:2px;border-radius:8px;background:var(--zsa-bg);border:1px solid var(--zsa-line);gap:2px;}',
	'.zsa-seg-btn{appearance:none;border:none;background:transparent;color:var(--zsa-muted);padding:3px 9px;border-radius:6px;font-size:11px;font-weight:600;cursor:pointer;line-height:1.3;}',
	'.zsa-seg-btn.is-active{background:var(--zsa-accent);color:#ffffff;}',
	'.zsa-donut-wrap{display:flex;align-items:center;gap:14px;flex-wrap:wrap;}',
	'.zsa-donut-svg{flex:none;overflow:visible;}',
	'.zsa-donut-slice{cursor:pointer;transition:stroke-width .16s ease,opacity .16s ease;}',
	'.zsa-donut-slice:hover{opacity:0.86;}',
	'.zsa-donut-legend{flex:1 1 150px;min-width:0;display:flex;flex-direction:column;gap:4px;}',
	'.zsa-leg-row{display:flex;align-items:center;gap:7px;padding:3px 6px;border-radius:7px;cursor:pointer;border:1px solid transparent;transition:background .12s ease,border-color .12s ease;}',
	'.zsa-leg-row:hover{background:var(--zsa-hover);}',
	'.zsa-leg-row.is-selected{background:var(--zsa-bg);border-color:var(--zsa-accent);}',
	'.zsa-leg-name{flex:1 1 auto;min-width:0;font-size:12px;font-weight:600;color:var(--zsa-ink);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;}',
	'.zsa-leg-val{font-size:11px;color:var(--zsa-muted);font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-variant-numeric:tabular-nums;white-space:nowrap;}',
	'.zsa-bar-list{display:flex;flex-direction:column;gap:6px;}',
	'.zsa-bar-row{display:grid;grid-template-columns:16px 24px minmax(0,1fr) auto;align-items:center;gap:8px;padding:4px 7px;border-radius:9px;cursor:pointer;border:1px solid transparent;transition:background .12s ease,border-color .12s ease;}',
	'.zsa-bar-row:hover{background:var(--zsa-hover);}',
	'.zsa-bar-row.is-selected{background:var(--zsa-bg);border-color:var(--zsa-accent);}',
	'.zsa-rank{font-size:11px;font-weight:750;color:var(--zsa-muted);font-variant-numeric:tabular-nums;text-align:center;}',
	'.zsa-rank.is-top{color:var(--zsa-accent);}',
	'.zsa-bar-mid{min-width:0;}',
	'.zsa-bar-top{display:flex;align-items:center;gap:5px;margin-bottom:3px;min-width:0;flex-wrap:nowrap;}',
	'.zsa-bar-name{font-size:12px;font-weight:650;color:var(--zsa-ink);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;}',
	'.zsa-bar-meta{font-size:10.5px;color:var(--zsa-muted);white-space:nowrap;font-variant-numeric:tabular-nums;}',
	'.zsa-bar-track{height:6px;border-radius:999px;background:var(--zsa-line);overflow:hidden;}',
	'.zsa-bar-fill{height:100%;border-radius:999px;transition:width .25s ease;}',
	'.zsa-bar-stat{text-align:right;font-size:11.5px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-variant-numeric:tabular-nums;white-space:nowrap;color:var(--zsa-ink2);}',
	'.zsa-bar-pct{font-size:10.5px;color:var(--zsa-muted);}',
	'.zsa-trend-box{background:var(--zsa-soft);border:1px solid var(--zsa-line);border-radius:12px;padding:11px 15px;margin-bottom:14px;}',
	'.zsa-toolbar{display:flex;flex-wrap:wrap;align-items:center;gap:6px;margin-bottom:10px;}',
	'.zsa-chip{appearance:none;border:1px solid var(--zsa-line);background:var(--zsa-soft);color:var(--zsa-ink2);border-radius:999px;padding:4px 10px;font-size:12px;font-weight:500;cursor:pointer;line-height:1.35;transition:all .15s ease;}',
	'.zsa-chip:hover{border-color:var(--zsa-line-strong);color:var(--zsa-ink);}',
	'.zsa-chip.is-active{background:var(--zsa-ink);color:var(--zsa-bg);border-color:var(--zsa-ink);font-weight:650;}',
	'.zsa-chip.is-filter-tag{background:var(--zsa-violet-bg);color:var(--zsa-violet);border-color:var(--zsa-violet-bd);font-weight:650;}',
	'.zsa-spacer{flex:1 1 auto;}',
	'.zsa-search{min-width:175px;max-width:250px;padding:5px 10px;border-radius:8px;border:1px solid var(--zsa-line);background:var(--zsa-bg);color:var(--zsa-ink);font-size:12px;line-height:1.4;}',
	'.zsa-search:focus{outline:none;border-color:var(--zsa-accent);}',
	'.zsa-link{display:inline-flex;align-items:center;gap:5px;padding:5px 11px;border-radius:999px;border:1px solid var(--zsa-line);background:var(--zsa-soft);color:var(--zsa-ink) !important;text-decoration:none !important;font-size:12px;font-weight:650;white-space:nowrap;cursor:pointer;}',
	'.zsa-link:hover{border-color:var(--zsa-accent);color:var(--zsa-accent) !important;}',
	'.zsa-table-wrap{overflow-x:auto;border:1px solid var(--zsa-line);border-radius:12px;background:var(--zsa-bg);}',
	'.zsa-table{width:100%;border-collapse:collapse;font-size:12.5px;margin:0 !important;background:var(--zsa-bg);}',
	'.zsa-table th{text-align:left;padding:8px 10px;font-size:11.5px;font-weight:650;color:var(--zsa-muted);background:var(--zsa-soft);border-bottom:1px solid var(--zsa-line);white-space:nowrap;}',
	'.zsa-table td{padding:8px 10px;border-bottom:1px solid var(--zsa-line);vertical-align:middle;background:var(--zsa-bg);color:var(--zsa-ink);}',
	'.zsa-table tr:last-child td{border-bottom:none;}',
	'.zsa-row{cursor:pointer;transition:background .12s ease;}',
	'.zsa-row:hover td{background:var(--zsa-soft);}',
	'.zsa-row.is-expanded td{background:var(--zsa-soft);border-bottom-color:transparent;}',
	'.zsa-detail-row td{background:var(--zsa-soft);padding:12px 14px 14px;}',
	'.zsa-dev-cell{display:flex;align-items:center;gap:8px;min-width:0;}',
	'.zsa-chev{display:inline-block;width:12px;color:var(--zsa-muted);font-size:11px;flex:none;text-align:center;}',
	'.zsa-dev-ico{width:28px;height:28px;border-radius:8px;display:inline-flex;align-items:center;justify-content:center;flex:none;border:1px solid var(--zsa-line);background:var(--zsa-soft);}',
	'.zsa-dev-info{min-width:0;}',
	'.zsa-dev-head{display:flex;align-items:center;gap:5px;flex-wrap:wrap;}',
	'.zsa-dev-name{font-weight:650;color:var(--zsa-ink);}',
	'.zsa-dev-meta{font-size:11px;color:var(--zsa-muted);font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;margin-top:2px;}',
	'.zsa-dot{width:7px;height:7px;border-radius:50%;flex:none;display:inline-block;}',
	'.zsa-dot.is-live{background:#10b981;box-shadow:0 0 0 3px rgba(16,185,129,0.22);}',
	'.zsa-dot.is-idle{background:#94a3b8;}',
	'.zsa-pill{display:inline-flex;align-items:center;gap:5px;padding:2px 7px;border-radius:999px;font-size:11px;font-weight:600;border:1px solid var(--zsa-line);background:var(--zsa-soft);color:var(--zsa-ink2);white-space:nowrap;line-height:1.35;}',
	'.zsa-pill.is-ok{background:var(--zsa-ok-bg);color:var(--zsa-ok);border-color:var(--zsa-ok-bd);}',
	'.zsa-pill.is-info{background:var(--zsa-info-bg);color:var(--zsa-info);border-color:var(--zsa-info-bd);}',
	'.zsa-pill.is-warn{background:var(--zsa-warn-bg);color:var(--zsa-warn);border-color:var(--zsa-warn-bd);}',
	'.zsa-pill.is-err{background:var(--zsa-err-bg);color:var(--zsa-err);border-color:var(--zsa-err-bd);}',
	'.zsa-pill.is-violet{background:var(--zsa-violet-bg);color:var(--zsa-violet);border-color:var(--zsa-violet-bd);}',
	'.zsa-pill.is-pink{background:var(--zsa-pink-bg);color:var(--zsa-pink);border-color:var(--zsa-pink-bd);}',
	'.zsa-app-list{display:flex;flex-wrap:wrap;align-items:center;gap:5px;}',
	'.zsa-app-live{box-shadow:0 0 0 1px currentColor inset;font-weight:700;}',
	'.zsa-pulse{width:6px;height:6px;border-radius:50%;background:#10b981;display:inline-block;flex:none;animation:zsaPulse 1.6s ease-in-out infinite;}',
	'@keyframes zsaPulse{0%,100%{opacity:1;transform:scale(1);}50%{opacity:.35;transform:scale(.75);}}',
	'.zsa-mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-variant-numeric:tabular-nums;white-space:nowrap;}',
	'.zsa-rate-dl{color:var(--zsa-ok);font-weight:650;}',
	'.zsa-rate-ul{color:var(--zsa-info);font-weight:600;}',
	'.zsa-dim{color:var(--zsa-muted);}',
	'.zsa-cat-bar{display:flex;height:5px;border-radius:999px;overflow:hidden;background:var(--zsa-line);margin-top:4px;max-width:136px;}',
	'.zsa-cat-seg{height:100%;min-width:2px;}',
	'.zsa-empty{padding:20px 12px;text-align:center;color:var(--zsa-muted);font-size:12.5px;}',
	'.zsa-detail-grid{display:grid;grid-template-columns:minmax(0,1.45fr) minmax(245px,1fr);gap:14px;align-items:start;}',
	'@media (max-width:860px){.zsa-detail-grid{grid-template-columns:1fr;}}',
	'.zsa-detail-side{display:flex;flex-direction:column;gap:12px;}',
	'.zsa-detail-panel{background:var(--zsa-bg);border:1px solid var(--zsa-line);border-radius:10px;padding:10px 12px;}',
	'.zsa-detail-title{font-size:11.5px;font-weight:700;color:var(--zsa-muted);margin:0 0 7px;display:flex;justify-content:space-between;align-items:center;}',
	'.zsa-mini-table{width:100%;border-collapse:collapse;font-size:12px;background:var(--zsa-bg);border:1px solid var(--zsa-line);border-radius:9px;overflow:hidden;}',
	'.zsa-mini-table th,.zsa-mini-table td{padding:6px 8px;border-bottom:1px solid var(--zsa-line);text-align:left;background:var(--zsa-bg);color:var(--zsa-ink);}',
	'.zsa-mini-table th{background:var(--zsa-soft);color:var(--zsa-muted);}',
	'.zsa-mini-table tr:last-child td{border-bottom:none;}',
	'.zsa-app-cell{display:inline-flex;align-items:center;gap:6px;}',
	'.zsa-share-bar{display:inline-block;width:54px;height:5px;border-radius:999px;background:var(--zsa-line);overflow:hidden;vertical-align:middle;margin-right:6px;}',
	'.zsa-share-fill{height:100%;border-radius:999px;}',
	'.zsa-axis{display:flex;justify-content:space-between;font-size:10px;color:var(--zsa-muted);font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;margin-top:4px;}'
].join('\n');

function ensureStyle() {
	if (typeof document === 'undefined' || !document.head || !document.getElementById) return;
	if (document.getElementById(STYLE_ID)) return;
	var st = document.createElement('style');
	st.id = STYLE_ID;
	st.textContent = SCOPED_CSS;
	document.head.appendChild(st);
}

function parseJsonSafe(raw) {
	if (raw && typeof raw === 'object') return raw;
	if (typeof raw !== 'string') return null;
	var s = raw.trim();
	if (!s) return null;
	try { return JSON.parse(s); } catch (e) { return null; }
}

function catInfo(catId) {
	return CAT_META[Number(catId)] || CAT_META[0];
}

function fmtBytes(n) {
	var v = Math.max(0, Number(n) || 0);
	if (v >= 1073741824) return (v / 1073741824).toFixed(2) + ' GB';
	if (v >= 1048576) return (v / 1048576).toFixed(1) + ' MB';
	if (v >= 1024) return (v / 1024).toFixed(1) + ' KB';
	return Math.round(v) + ' B';
}

function fmtRate(bytesPerSec) {
	var v = Number(bytesPerSec) || 0;
	if (v <= 0) return '0 B/s';
	if (v >= 1048576) return (v / 1048576).toFixed(2) + ' MB/s';
	if (v >= 1024) return (v / 1024).toFixed(1) + ' KB/s';
	return Math.round(v) + ' B/s';
}

function fmtDuration(sec) {
	var s = Math.max(0, Math.floor(Number(sec) || 0));
	if (s < 60) return s + ' 秒';
	var m = Math.floor(s / 60);
	if (m < 60) return m + ' 分 ' + (s % 60) + ' 秒';
	var h = Math.floor(m / 60);
	return h + ' 时 ' + (m % 60) + ' 分';
}

function fmtShortDuration(sec) {
	var s = Math.max(0, Math.floor(Number(sec) || 0));
	if (s === 0) return '<1分';
	if (s < 60) return s + '秒';
	var m = Math.floor(s / 60);
	if (m < 60) return m + '分';
	var h = Math.floor(m / 60);
	var rm = m % 60;
	return rm > 0 ? (h + '时' + rm + '分') : (h + '小时');
}

function fmtIdle(sec) {
	var s = Math.max(0, Math.floor(Number(sec) || 0));
	if (s <= 15) return '在线活跃';
	if (s < 60) return s + 's 前活动';
	if (s < 3600) return Math.floor(s / 60) + 'm 前';
	return Math.floor(s / 3600) + 'h 前';
}

function fmtSlotRange(slotIdx) {
	var s = Number(slotIdx);
	if (!isFinite(s) || s < 0 || s > 47) return '--:--';
	var m0 = s * 30;
	var m1 = (s + 1) * 30;
	var pad = function(n) { return n < 10 ? ('0' + n) : String(n); };
	return pad(Math.floor(m0 / 60)) + ':' + pad(m0 % 60) + '–' + pad(Math.floor(m1 / 60)) + ':' + pad(m1 % 60);
}

function hashStr(s) {
	var h = 0;
	var str = String(s || '');
	for (var i = 0; i < str.length; i++) h = ((h << 5) - h + str.charCodeAt(i)) | 0;
	return Math.abs(h);
}

function resolveBrand(appName, catId) {
	var name = String(appName || '');
	for (var i = 0; i < BRAND_RULES.length; i++) {
		if (BRAND_RULES[i].re.test(name)) return BRAND_RULES[i];
	}
	var ci = catInfo(catId);
	var bg = (Number(catId) > 0 && ci.color) ? ci.color : FALLBACK_PALETTE[hashStr(name) % FALLBACK_PALETTE.length];
	return { bg: bg, fg: '#FFFFFF', icon: ci.icon || 'spark' };
}

function lookupSprite(pack, appId, appName) {
	if (!pack || typeof pack !== 'object') return null;
	var rawName = String(appName || '').trim();
	var cleanName = rawName.replace(/^[^·]+·\s*/, '').trim();
	var pos = null;
	if (pack.by_name && rawName && Array.isArray(pack.by_name[rawName]))
		pos = pack.by_name[rawName];
	else if (pack.by_name && cleanName && Array.isArray(pack.by_name[cleanName]))
		pos = pack.by_name[cleanName];
	else if (pack.by_id && Array.isArray(pack.by_id[String(appId)]))
		pos = pack.by_id[String(appId)];
	else if (pack.apps && Array.isArray(pack.apps[String(appId)]))
		pos = pack.apps[String(appId)];
	if (!pos || pos.length < 2) return null;
	return {
		col: Number(pos[0]) || 0,
		row: Number(pos[1]) || 0,
		cols: Number(pack.cols) || 10,
		rows: Number(pack.rows) || 10,
		ver: pack.ver ? String(pack.ver) : ''
	};
}

function makeSvgIcon(paths, size, color) {
	if (typeof document === 'undefined' || typeof document.createElementNS !== 'function')
		return E('span', {});
	var svg = document.createElementNS(SVG_NS, 'svg');
	svg.setAttribute('viewBox', '0 0 24 24');
	svg.setAttribute('width', String(size || 16));
	svg.setAttribute('height', String(size || 16));
	svg.setAttribute('fill', 'none');
	svg.setAttribute('stroke', color || 'currentColor');
	svg.setAttribute('stroke-width', '2');
	svg.setAttribute('stroke-linecap', 'round');
	svg.setAttribute('stroke-linejoin', 'round');
	svg.setAttribute('aria-hidden', 'true');
	(paths || []).forEach(function(d) {
		var p = document.createElementNS(SVG_NS, 'path');
		p.setAttribute('d', d);
		svg.appendChild(p);
	});
	return svg;
}

function makeAppIcon(appId, appName, catId, sizePx, iconPack) {
	var sz = sizePx || 24;
	var radius = sz >= 32 ? 9 : (sz >= 22 ? 6 : (sz >= 17 ? 5 : 4));
	var sp = lookupSprite(iconPack, appId, appName);
	if (sp) {
		var url = ICON_PACK_BASE + '/sprite.webp' + (sp.ver ? ('?v=' + encodeURIComponent(sp.ver)) : '');
		return E('span', {
			'class': 'zsa-ico-sprite',
			'data-sprite-icon': String(appName || ''),
			'style': 'width:' + sz + 'px;height:' + sz + 'px;border-radius:' + radius + 'px;background-image:url("' + url + '");background-size:' + (sp.cols * sz) + 'px ' + (sp.rows * sz) + 'px;background-position:-' + (sp.col * sz) + 'px -' + (sp.row * sz) + 'px;'
		});
	}
	var b = resolveBrand(appName, catId);
	var fSize = sz >= 32 ? 11 : (sz >= 22 ? 9 : (sz >= 17 ? 7.5 : 7));
	var inner;
	if (b.icon && APP_ICON_PATHS[b.icon]) {
		inner = makeSvgIcon(APP_ICON_PATHS[b.icon], Math.max(10, Math.round(sz * 0.56)), b.fg);
	} else {
		var glyph = b.glyph || String(appName || 'A').slice(0, 1);
		if (sz <= 16 && glyph.length > 2) glyph = glyph.slice(0, 1);
		inner = glyph;
	}
	return E('span', {
		'class': 'zsa-brand-ico',
		'data-brand-color': b.bg,
		'style': 'width:' + sz + 'px;height:' + sz + 'px;border-radius:' + radius + 'px;font-size:' + fSize + 'px;background:' + b.bg + ';color:' + b.fg + ';'
	}, inner);
}

function makeCatIcon(catId, size) {
	var ci = catInfo(catId);
	return makeSvgIcon(APP_ICON_PATHS[ci.icon] || APP_ICON_PATHS.spark, size || 14, ci.color);
}

function resolveDeviceType(hostname) {
	var s = String(hostname || '').toLowerCase();
	if (!s) return 'generic';
	if (/ipad|pad|tablet|tab[\s_-]|matepad|mi[\s_-]?pad/.test(s)) return 'tablet';
	if (/iphone|xiaomi|redmi|mi[\s_-]|pixel|galaxy|huawei|honor|oppo|vivo|oneplus|realme|phone|android/.test(s)) return 'phone';
	if (/macbook|thinkpad|surface|laptop|notebook|\bmac\b|^mac-|^mac$/.test(s)) return 'laptop';
	if (/imac|desktop|win-|workstation|\bpc\b/.test(s)) return 'desktop';
	if (/nas|synology|qnap|unraid|truenas|server|pve|docker|ubuntu|debian|linux/.test(s)) return 'nas';
	if (/appletv|apple-tv|mibox|shield|projector|\btv\b|电视/.test(s)) return 'tv';
	if (/ps4|ps5|playstation|xbox|nintendo|switch|steamdeck/.test(s)) return 'console';
	if (/homepod|echo|xiaoai|mijia|camera|cam|sensor|ac-|air|esp|tuya|iot|aqara|yeelight|roborock|vacuum/.test(s)) return 'iot';
	return 'generic';
}

function makeDeviceBadge(hostname) {
	var dtype = resolveDeviceType(hostname);
	var meta = DEVICE_ICON_META[dtype] || DEVICE_ICON_META.generic;
	return E('span', {
		'class': 'zsa-dev-ico',
		'data-device-type': dtype,
		'title': dtype
	}, makeSvgIcon(meta.paths, 16, meta.color));
}

function makePill(text, tone, extraCls) {
	var cls = 'zsa-pill' + (tone && tone !== 'muted' ? (' is-' + tone) : '') + (extraCls ? (' ' + extraCls) : '');
	return E('span', { 'class': cls }, String(text || '-'));
}

function buildMiniCatBar(catSummary) {
	var list = Array.isArray(catSummary) ? catSummary.filter(function(c) { return (Number(c.bytes) || 0) > 0; }) : [];
	if (!list.length) return E('div', { 'class': 'zsa-cat-bar' });
	var total = 0;
	list.forEach(function(c) { total += Number(c.bytes) || 0; });
	if (total <= 0) return E('div', { 'class': 'zsa-cat-bar' });
	var sorted = list.slice().sort(function(a, b) { return (Number(b.bytes) || 0) - (Number(a.bytes) || 0); });
	return E('div', { 'class': 'zsa-cat-bar' }, sorted.map(function(c) {
		var ci = catInfo(c.cat_id);
		var pct = Math.max(1.5, ((Number(c.bytes) || 0) / total) * 100);
		return E('div', {
			'class': 'zsa-cat-seg',
			'style': 'width:' + pct.toFixed(1) + '%;background:' + ci.color + ';',
			'title': (c.name || ci.name) + ': ' + fmtBytes(c.bytes) + ' (' + Math.round(((Number(c.bytes) || 0) / total) * 100) + '%)'
		});
	}));
}

function buildSlotsSvg(slots, curSlot, width, height, accentColor) {
	if (typeof document === 'undefined' || typeof document.createElementNS !== 'function')
		return E('span', { 'class': 'zsa-mono zsa-dim' }, '24h');
	var arr = Array.isArray(slots) && slots.length === 48 ? slots : new Array(48).fill(0);
	var maxV = 1;
	for (var i = 0; i < 48; i++) {
		var v = Number(arr[i]) || 0;
		if (v > maxV) maxV = v;
	}
	var svg = document.createElementNS(SVG_NS, 'svg');
	svg.setAttribute('viewBox', '0 0 ' + width + ' ' + height);
	svg.setAttribute('width', String(width));
	svg.setAttribute('height', String(height));
	svg.setAttribute('style', 'display:block;width:100%;height:' + height + 'px;max-width:' + width + 'px;');
	svg.setAttribute('aria-label', '24小时每半小时流量趋势');

	var step = width / 48;
	var barW = Math.max(1.2, step - 0.8);
	for (var s = 0; s < 48; s++) {
		var bv = Number(arr[s]) || 0;
		var h = bv > 0 ? Math.max(2, Math.round((bv / maxV) * (height - 2))) : 1;
		var rect = document.createElementNS(SVG_NS, 'rect');
		rect.setAttribute('x', (s * step).toFixed(1));
		rect.setAttribute('y', String(height - h));
		rect.setAttribute('width', barW.toFixed(1));
		rect.setAttribute('height', String(h));
		rect.setAttribute('rx', '0.8');
		var isCur = (Number(curSlot) === s);
		rect.setAttribute('fill', isCur ? (accentColor || '#5968d6') : (bv > 0 ? '#10b981' : 'rgba(148,163,184,0.28)'));
		svg.appendChild(rect);
	}
	return svg;
}

function buildRingSvg(items, total, size, strokeW, selectedId, onClickItem, centerTop, centerVal, centerSub, ariaLabel) {
	if (typeof document === 'undefined' || typeof document.createElementNS !== 'function')
		return E('div', {});
	var half = size / 2;
	var r = Math.max(16, half - strokeW / 2 - 4);
	var circ = 2 * Math.PI * r;

	var svg = document.createElementNS(SVG_NS, 'svg');
	svg.setAttribute('class', 'zsa-donut-svg');
	svg.setAttribute('viewBox', '0 0 ' + size + ' ' + size);
	svg.setAttribute('width', String(size));
	svg.setAttribute('height', String(size));
	svg.setAttribute('aria-label', ariaLabel || '流量占比环形图');

	var bgCircle = document.createElementNS(SVG_NS, 'circle');
	bgCircle.setAttribute('cx', String(half));
	bgCircle.setAttribute('cy', String(half));
	bgCircle.setAttribute('r', String(r));
	bgCircle.setAttribute('fill', 'none');
	bgCircle.setAttribute('stroke', 'rgba(148,163,184,0.22)');
	bgCircle.setAttribute('stroke-width', String(strokeW));
	svg.appendChild(bgCircle);

	var offset = 0;
	if (total > 0 && items.length) {
		items.forEach(function(it) {
			var frac = it.value / total;
			var segLen = frac * circ;
			var gap = items.length > 1 ? Math.min(2.2, segLen * 0.25) : 0;
			var dash = Math.max(1.5, segLen - gap);
			var isSel = (selectedId !== null && selectedId !== undefined && String(selectedId) === String(it.id));
			var cEl = document.createElementNS(SVG_NS, 'circle');
			cEl.setAttribute('class', 'zsa-donut-slice' + (isSel ? ' is-selected' : ''));
			cEl.setAttribute('data-slice-id', String(it.id));
			cEl.setAttribute('cx', String(half));
			cEl.setAttribute('cy', String(half));
			cEl.setAttribute('r', String(r));
			cEl.setAttribute('fill', 'none');
			cEl.setAttribute('stroke', it.color);
			cEl.setAttribute('stroke-width', String(isSel ? (strokeW + 4) : strokeW));
			cEl.setAttribute('stroke-dasharray', dash.toFixed(2) + ' ' + circ.toFixed(2));
			cEl.setAttribute('stroke-dashoffset', (-offset).toFixed(2));
			cEl.setAttribute('transform', 'rotate(-90 ' + half + ' ' + half + ')');
			if (selectedId !== null && selectedId !== undefined && !isSel)
				cEl.setAttribute('opacity', '0.42');
			if (typeof onClickItem === 'function' && it.clickable !== false) {
				cEl.addEventListener('click', function() { onClickItem(it); });
			}
			svg.appendChild(cEl);
			offset += segLen;
		});
	}

	var mkText = function(y, fSize, weight, fill, txt) {
		var t = document.createElementNS(SVG_NS, 'text');
		t.setAttribute('x', String(half));
		t.setAttribute('y', String(y));
		t.setAttribute('text-anchor', 'middle');
		t.setAttribute('font-size', String(fSize));
		t.setAttribute('font-weight', String(weight));
		t.setAttribute('fill', fill);
		t.textContent = txt;
		return t;
	};

	if (size >= 136) {
		svg.appendChild(mkText(half - 14, 10.5, 600, 'var(--zsa-muted)', centerTop));
		svg.appendChild(mkText(half + 7, 15.5, 750, 'var(--zsa-ink)', centerVal));
		svg.appendChild(mkText(half + 23, 10, 500, 'var(--zsa-muted)', centerSub));
	} else {
		svg.appendChild(mkText(half - 3, 12.5, 750, 'var(--zsa-ink)', centerVal));
		svg.appendChild(mkText(half + 12, 9.5, 500, 'var(--zsa-muted)', centerSub));
	}
	return svg;
}

var APP_ALIAS_MAP = {
	'在线高清视频': 'YouTube',
	'影视流媒体': 'Netflix',
	'游戏直播流': 'Twitch直播',
	'微信生态服务': '微信',
	'抖音视频': '抖音',
	'快手视频': '快手',
	'爱奇艺视频': '爱奇艺',
	'美团生活': '美团',
	'知乎社区': '知乎',
	'京东商城': '京东',
	'百度搜索': '百度',
	'代码研发协作': 'GitHub',
	'Steam联机对战': 'Steam游戏',
	'Steam游戏下载': 'Steam游戏',
	'Apple应用商店': 'App Store下载',
	'Apple系统更新': 'App Store下载',
	'Windows系统更新': 'Windows更新',
	'NAS私有云同步': '群晖NAS',
	'OneDrive同步': 'OneDrive',
	'迅雷P2P加速': '迅雷下载',
	'飞书协作': '飞书'
};

var GENERIC_BUCKETS = {
	'社交通讯服务': 1, '手游竞技对战': 1, '端游射击联机': 1, '腾讯竞技对战': 1,
	'国际竞技联机': 1, '云游戏串流': 1, '主机联机服务': 1, '即时音视频通话': 1,
	'语音开黑通话': 1, '实时音视频通话': 1, '推拉流直播': 1, '加密组网互联': 1,
	'异地组网互联': 1, 'BT种子追踪': 1, 'PCDN边缘缓存': 1, 'BT下载传输': 1,
	'电驴P2P传输': 1, '电驴P2P节点': 1, 'NTP时间同步': 1, '阿里加密DNS': 1,
	'腾讯加密DNS': 1, '常规未归类流量': 1, '未归类流量': 1, '其他流量': 1,
	'影音流媒': 1, '游戏对战': 1, '社交通讯': 1, '直播互动': 1, '网页资讯': 1,
	'办公协作': 1, '云盘同步': 1, '高速下载': 1, '代理隧道': 1, 'P2P雷区': 1,
	'系统控制': 1, '未知应用': 1
};

function canonicalizeAppName(raw) {
	var s = String(raw || '').replace(/^[^·]+·\s*/, '').trim();
	if (!s) return '';
	return APP_ALIAS_MAP[s] || s;
}

function isConcreteApp(ap, canonName) {
	if (!ap || !(Number(ap.app_id) > 0))
		return false;
	var name = canonName || canonicalizeAppName(ap.app_name || ap.label);
	if (!name || GENERIC_BUCKETS[name])
		return false;
	return true;
}

function isNamedApp(ap) {
	return isConcreteApp(ap);
}

function readQueryAppParam() {
	if (typeof window === 'undefined' || !window.location || !window.location.search)
		return '';
	var s = String(window.location.search).replace(/^\?/, '');
	if (!s) return '';
	var parts = s.split('&');
	for (var i = 0; i < parts.length; i++) {
		var kv = parts[i].split('=');
		if (kv[0] === 'app' && kv.length >= 2) {
			try { return decodeURIComponent(kv.slice(1).join('=').replace(/\+/g, ' ')).trim(); }
			catch (e) { return ''; }
		}
	}
	return '';
}

function detectDarkTheme() {
	if (typeof document === 'undefined' || !document.body) return false;
	var body = document.body;
	var html = document.documentElement;
	var bTheme = body.getAttribute ? String(body.getAttribute('theme') || '').toLowerCase() : '';
	var dTheme = body.getAttribute ? String(body.getAttribute('data-theme') || '').toLowerCase() : '';
	var hDark = html && html.classList && html.classList.contains ? html.classList.contains('dark') : false;
	if (bTheme === 'dark' || dTheme === 'dark' || hDark) return true;
	if (bTheme === 'light' || dTheme === 'light') return false;
	if (typeof window !== 'undefined' && typeof window.getComputedStyle === 'function') {
		try {
			var bg = String(window.getComputedStyle(body).backgroundColor || '');
			var m = bg.match(/rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)/);
			if (m) return ((Number(m[1]) * 299 + Number(m[2]) * 587 + Number(m[3]) * 114) / 1000) < 128;
		} catch (e) { /* ignore */ }
	}
	return false;
}

return view.extend({
	prevSample: null,
	viewModel: null,
	iconPack: null,
	filterKey: 'all',
	catFilter: null,
	appFilter: null,
	pendingAppParam: '',
	donutMode: 'app',
	barMode: 'bytes',
	searchQuery: '',
	expandedMac: null,
	show24h: true,
	pageEl: null,
	statusPillEl: null,
	trendBtnEl: null,
	kpiEl: null,
	wallEl: null,
	chartsEl: null,
	trendEl: null,
	activeTagWrapEl: null,
	countEl: null,
	tableWrapEl: null,
	chipEls: null,

	fetchIconPack: function() {
		if (typeof window !== 'undefined' && window.__ZTE_APP_ICON_PACK__ !== undefined)
			return Promise.resolve(window.__ZTE_APP_ICON_PACK__);
		if (typeof fetch !== 'function')
			return Promise.resolve(null);
		return fetch(ICON_PACK_BASE + '/apps.json', { credentials: 'same-origin' }).then(function(res) {
			if (!res || !res.ok) return null;
			return res.json();
		}).then(function(pack) {
			var valid = (pack && typeof pack === 'object' && (pack.by_name || pack.by_id || pack.apps)) ? pack : null;
			if (typeof window !== 'undefined') window.__ZTE_APP_ICON_PACK__ = valid;
			return valid;
		}).catch(function() {
			if (typeof window !== 'undefined') window.__ZTE_APP_ICON_PACK__ = null;
			return null;
		});
	},

	fetchSnapshot: function() {
		return fs.exec_direct(SQM_CTL, ['mac-snap'], 'json').then(function(raw) {
			var parsed = parseJsonSafe(raw);
			return parsed && typeof parsed === 'object' ? parsed : { available: false, clients: [] };
		}).catch(function(err) {
			return { available: false, clients: [], error: (err && err.message) ? err.message : String(err) };
		});
	},

	load: function() {
		ensureStyle();
		this.pendingAppParam = readQueryAppParam();
		return Promise.all([this.fetchSnapshot(), this.fetchIconPack()]);
	},

	syncTheme: function() {
		if (!this.pageEl || typeof this.pageEl.setAttribute !== 'function') return;
		this.pageEl.setAttribute('data-zsa-dark', detectDarkTheme() ? '1' : '0');
	},

	processSnapshot: function(data, nowMs) {
		var ts = isFinite(Number(nowMs)) ? Number(nowMs) : Date.now();
		var prev = this.prevSample;
		var dtSec = (prev && ts > prev.tsMs) ? ((ts - prev.tsMs) / 1000) : 0;
		var validDt = (dtSec >= 0.5 && dtSec <= 60);

		var rawClients = (data && Array.isArray(data.clients)) ? data.clients : [];
		var curSlot = (data && data.cur_slot != null) ? Number(data.cur_slot) : -1;
		var nextClientsMap = {};
		var totalDlBps = 0;
		var totalUlBps = 0;
		var totalRxBytes = 0;
		var totalTxBytes = 0;
		var activeCount = 0;
		var liveAppsSet = {};
		var lanCatBytes = {};
		var lanAppAgg = {};
		var lanSlots = new Array(48).fill(0);

		var clients = rawClients.map(function(c) {
			var mac = String(c.mac || '').toLowerCase();
			var rx = Math.max(0, Number(c.rx_bytes) || 0);
			var tx = Math.max(0, Number(c.tx_bytes) || 0);
			var idle = Math.max(0, Number(c.idle_sec) || 0);
			var displayName = c.hostname || c.ip || mac || '未知设备';
			var prevC = (prev && prev.clients && prev.clients[mac]) ? prev.clients[mac] : null;

			/* Kernel 317: rx_bytes = is_dl (WAN->LAN download), tx_bytes = !is_dl (LAN->WAN upload) */
			var dlBps = (validDt && prevC && rx >= prevC.rx) ? ((rx - prevC.rx) / dtSec) : 0;
			var ulBps = (validDt && prevC && tx >= prevC.tx) ? ((tx - prevC.tx) / dtSec) : 0;
			totalDlBps += dlBps;
			totalUlBps += ulBps;
			totalRxBytes += rx;
			totalTxBytes += tx;

			var isActive = (dlBps + ulBps >= 512) || (idle <= 30);
			if (isActive) activeCount++;

			var slots = Array.isArray(c.slots) && c.slots.length === 48 ? c.slots : new Array(48).fill(0);
			for (var si = 0; si < 48; si++) lanSlots[si] += Math.max(0, Number(slots[si]) || 0);

			var nextAppsMap = {};
			var mergedClientApps = {};
			(Array.isArray(c.apps) ? c.apps : []).forEach(function(ap) {
				var rawKey = String(ap.app_id || 0) + ':' + String(ap.cat_id || 0);
				var aBytes = Math.max(0, Number(ap.bytes) || 0);
				var aHits = Math.max(0, Number(ap.hits) || 0);
				var aSec = Math.max(0, Number(ap.active_sec) || 0);
				var prevA = (prevC && prevC.apps && prevC.apps[rawKey]) ? prevC.apps[rawKey] : null;
				var dBytes = (validDt && prevA && aBytes >= prevA.bytes) ? (aBytes - prevA.bytes) : 0;
				var dHits = (validDt && prevA && aHits >= prevA.hits) ? (aHits - prevA.hits) : 0;
				nextAppsMap[rawKey] = { bytes: aBytes, hits: aHits };

				var appName = canonicalizeAppName(ap.app_name || ap.label || '');
				var concrete = isConcreteApp(ap, appName);
				if (!concrete) return;
				var isLive = (dBytes > 0 || dHits > 0);
				var catId = Number(ap.cat_id) || 0;
				var catName = ap.cat_name || catInfo(catId).name;
				var qNum = Number(ap.queue);
				var brand = resolveBrand(appName, catId);
				var cKey = 'app:' + appName;

				if (!mergedClientApps[cKey]) {
					mergedClientApps[cKey] = {
						key: cKey,
						app_id: Number(ap.app_id) || 0,
						cat_id: catId,
						cat_name: catName,
						app_name: appName,
						label: appName,
						brand: brand,
						queue: isFinite(qNum) ? qNum : 4,
						hits: 0,
						active_sec: 0,
						bytes: 0,
						delta_bytes: 0,
						delta_hits: 0,
						live: false
					};
				}
				var mc = mergedClientApps[cKey];
				mc.bytes += aBytes;
				mc.hits += aHits;
				mc.active_sec += aSec;
				mc.delta_bytes += dBytes;
				mc.delta_hits += dHits;
				if (isLive) mc.live = true;
				if (Number(ap.app_id) >= 5000) mc.app_id = Number(ap.app_id);
				if (isFinite(qNum) && qNum < mc.queue) mc.queue = qNum;
			});

			var apps = Object.keys(mergedClientApps).map(function(k) { return mergedClientApps[k]; });
			apps.forEach(function(mc) {
				if (mc.live) liveAppsSet[mc.app_name] = mc.cat_id;
				if (mc.bytes > 0 || mc.hits > 0) {
					if (!lanAppAgg[mc.key]) {
						lanAppAgg[mc.key] = {
							key: mc.key,
							app_id: mc.app_id,
							cat_id: mc.cat_id,
							cat_name: mc.cat_name,
							app_name: mc.app_name,
							brand: mc.brand,
							queue: mc.queue,
							bytes: 0,
							delta_bytes: 0,
							hits: 0,
							active_sec: 0,
							devices: 0,
							deviceNames: [],
							live: false
						};
					}
					lanAppAgg[mc.key].bytes += mc.bytes;
					lanAppAgg[mc.key].delta_bytes += mc.delta_bytes;
					lanAppAgg[mc.key].hits += mc.hits;
					lanAppAgg[mc.key].active_sec += mc.active_sec;
					lanAppAgg[mc.key].devices += 1;
					if (lanAppAgg[mc.key].deviceNames.indexOf(displayName) === -1)
						lanAppAgg[mc.key].deviceNames.push(displayName);
					if (mc.live) lanAppAgg[mc.key].live = true;
					if (mc.app_id >= 5000) lanAppAgg[mc.key].app_id = mc.app_id;
					if (mc.queue < lanAppAgg[mc.key].queue) lanAppAgg[mc.key].queue = mc.queue;
				}
			});

			apps.sort(function(a, b) {
				if (a.live !== b.live) return a.live ? -1 : 1;
				if (b.delta_bytes !== a.delta_bytes) return b.delta_bytes - a.delta_bytes;
				if (b.bytes !== a.bytes) return b.bytes - a.bytes;
				return b.hits - a.hits;
			});

			var catSummary = Array.isArray(c.cat_summary) ? c.cat_summary : [];
			catSummary.forEach(function(cs) {
				var cid = Number(cs.cat_id) || 0;
				lanCatBytes[cid] = (lanCatBytes[cid] || 0) + (Number(cs.bytes) || 0);
			});

			nextClientsMap[mac] = { rx: rx, tx: tx, apps: nextAppsMap };

			var namedApps = apps;
			return {
				mac: mac,
				ip: c.ip || '',
				hostname: c.hostname || '',
				displayName: displayName,
				is_p2p: !!c.is_p2p,
				is_pcdn: !!c.is_pcdn,
				idle_sec: idle,
				is_active: isActive,
				rx_bytes: rx,
				tx_bytes: tx,
				total_bytes: rx + tx,
				dl_bps: dlBps,
				ul_bps: ulBps,
				total_bps: dlBps + ulBps,
				slots: slots,
				apps: apps,
				namedApps: namedApps,
				cat_summary: catSummary,
				has_game: namedApps.some(function(a) { return a.cat_id === 1; }),
				has_media: namedApps.some(function(a) { return a.cat_id === 3 || a.cat_id === 4; })
			};
		});

		clients.sort(function(a, b) {
			var aFast = a.total_bps >= 1024 ? 1 : 0;
			var bFast = b.total_bps >= 1024 ? 1 : 0;
			if (bFast !== aFast) return bFast - aFast;
			if (aFast && b.total_bps !== a.total_bps) return b.total_bps - a.total_bps;
			if (a.is_active !== b.is_active) return a.is_active ? -1 : 1;
			return b.total_bytes - a.total_bytes;
		});

		var lanCats = Object.keys(lanCatBytes).map(function(k) {
			var cid = Number(k);
			return { cat_id: cid, name: catInfo(cid).name, bytes: lanCatBytes[k] };
		}).filter(function(x) { return x.bytes > 0; })
			.sort(function(a, b) { return b.bytes - a.bytes; });

		var allNamedApps = Object.keys(lanAppAgg).map(function(k) { return lanAppAgg[k]; });
		var topApps = allNamedApps.slice().sort(function(a, b) {
			if (b.bytes !== a.bytes) return b.bytes - a.bytes;
			return b.hits - a.hits;
		});
		var topAppsByDur = allNamedApps.slice().sort(function(a, b) {
			if (b.active_sec !== a.active_sec) return b.active_sec - a.active_sec;
			return b.bytes - a.bytes;
		});
		var wallApps = allNamedApps.slice().sort(function(a, b) {
			if (a.live !== b.live) return a.live ? -1 : 1;
			if (b.delta_bytes !== a.delta_bytes) return b.delta_bytes - a.delta_bytes;
			if (b.bytes !== a.bytes) return b.bytes - a.bytes;
			return b.active_sec - a.active_sec;
		});

		if (this.pendingAppParam) {
			var targetName = this.pendingAppParam;
			var matched = allNamedApps.find(function(a) { return a.app_name === targetName; });
			if (matched) {
				this.appFilter = { key: matched.key, name: matched.app_name };
			} else {
				this.appFilter = { key: null, name: targetName };
			}
			this.pendingAppParam = '';
		}

		var liveAppNames = Object.keys(liveAppsSet);
		var totalCatBytes = 0;
		lanCats.forEach(function(c) { totalCatBytes += c.bytes; });
		var totalNamedBytes = 0;
		var totalNamedDur = 0;
		topApps.forEach(function(a) {
			totalNamedBytes += a.bytes;
			totalNamedDur += a.active_sec;
		});
		var lanPeakSlot = 0;
		for (var p = 0; p < 48; p++) {
			if (lanSlots[p] > lanPeakSlot) lanPeakSlot = lanSlots[p];
		}

		this.prevSample = { tsMs: ts, clients: nextClientsMap };
		this.viewModel = {
			available: !!(data && data.available),
			hasDelta: validDt,
			error: data && data.error ? String(data.error) : '',
			cur_slot: curSlot,
			clients: clients,
			activeCount: activeCount,
			totalDlBps: totalDlBps,
			totalUlBps: totalUlBps,
			totalRxBytes: totalRxBytes,
			totalTxBytes: totalTxBytes,
			totalCatBytes: totalCatBytes,
			totalNamedBytes: totalNamedBytes,
			totalNamedDur: totalNamedDur,
			liveAppCount: liveAppNames.length,
			liveAppNames: liveAppNames,
			lanCats: lanCats,
			topApps: topApps,
			topAppsByDur: topAppsByDur,
			wallApps: wallApps,
			lanSlots: lanSlots,
			lanPeakSlot: lanPeakSlot
		};
		return this.viewModel;
	},

	updateStatusPill: function(vm) {
		if (!this.statusPillEl) return;
		if (!vm || !vm.available) {
			dom.content(this.statusPillEl, [
				E('span', { 'class': 'zsa-dot is-idle' }),
				E('span', {}, vm && vm.error ? '读取异常' : '连接中…')
			]);
			this.statusPillEl.className = 'zsa-pill';
			return;
		}
		dom.content(this.statusPillEl, [
			E('span', { 'class': 'zsa-dot is-live' }),
			E('span', {}, vm.hasDelta ? '实时监控 · 5s' : '首次采样中…')
		]);
		this.statusPillEl.className = 'zsa-pill is-ok';
	},

	buildKpiStrip: function(vm) {
		var topApp = vm.topApps[0] || null;
		var appMain = vm.liveAppCount > 0
			? (vm.liveAppCount + ' 个运行中')
			: (topApp ? topApp.app_name : '等待识别');
		var appSub = vm.liveAppCount > 0
			? vm.liveAppNames.slice(0, 3).join(' · ')
			: (topApp ? ('今日主力 · ' + fmtBytes(topApp.bytes)) : '跨轮询周期自动识别实时活动');
		var namedCatCount = vm.lanCats.filter(function(c) { return c.cat_id !== 0; }).length;

		return E('div', { 'class': 'zsa-kpis' }, [
			E('div', { 'class': 'zsa-kpi' }, [
				E('div', { 'class': 'zsa-kpi-label' }, '在线活跃终端'),
				E('div', { 'class': 'zsa-kpi-val' }, vm.activeCount + ' / ' + vm.clients.length + ' 台'),
				E('div', { 'class': 'zsa-kpi-sub' }, '近 30 秒活跃')
			]),
			E('div', { 'class': 'zsa-kpi' }, [
				E('div', { 'class': 'zsa-kpi-label' }, '实时总下行 / 上行'),
				E('div', { 'class': 'zsa-kpi-val' }, vm.hasDelta ? [
					E('span', { 'class': 'zsa-rate-dl' }, '↓ ' + fmtRate(vm.totalDlBps)),
					E('span', { 'class': 'zsa-dim', 'style': 'margin:0 5px;' }, '/'),
					E('span', { 'class': 'zsa-rate-ul' }, '↑ ' + fmtRate(vm.totalUlBps))
				] : [
					E('span', { 'class': 'zsa-dim' }, '采样中…')
				]),
				E('div', { 'class': 'zsa-kpi-sub' }, vm.hasDelta ? '每 5 秒更新' : '首次采样中')
			]),
			E('div', { 'class': 'zsa-kpi' }, [
				E('div', { 'class': 'zsa-kpi-label' }, '当前活跃具体应用'),
				E('div', { 'class': 'zsa-kpi-val' }, appMain),
				E('div', { 'class': 'zsa-kpi-sub' }, appSub)
			]),
			E('div', { 'class': 'zsa-kpi' }, [
				E('div', { 'class': 'zsa-kpi-label' }, '今日识别应用与总流量'),
				E('div', { 'class': 'zsa-kpi-val' }, vm.topApps.length + ' 项 · ' + namedCatCount + ' 类'),
				E('div', { 'class': 'zsa-kpi-sub' }, '↓ ' + fmtBytes(vm.totalRxBytes) + ' · ↑ ' + fmtBytes(vm.totalTxBytes))
			])
		]);
	},

	buildSpecificAppsWall: function(vm) {
		var self = this;
		if (!vm.available) return E([]);
		var list = (vm.wallApps || []).slice(0, 12);
		if (!list.length) return E([]);

		return E('div', { 'class': 'zsa-wall-wrap' }, [
			E('div', { 'class': 'zsa-section-head' }, [
				E('span', { 'class': 'zsa-section-title' }, [
					E('span', {}, '当前活跃与热门具体应用'),
					makePill(vm.liveAppCount > 0 ? (vm.liveAppCount + ' 项实时活跃') : ('共 ' + vm.topApps.length + ' 项具体应用'), vm.liveAppCount > 0 ? 'ok' : 'info')
				]),
				E('span', { 'class': 'zsa-section-sub' }, '点击筛选终端')
			]),
			E('div', { 'class': 'zsa-wall-grid' }, list.map(function(ap) {
				var isSel = !!(self.appFilter && (self.appFilter.key ? self.appFilter.key === ap.key : self.appFilter.name === ap.app_name));
				var devText = ap.deviceNames.slice(0, 2).join(' · ') + (ap.deviceNames.length > 2 ? (' +' + (ap.deviceNames.length - 2)) : '');
				return E('div', {
					'class': 'zsa-app-card' + (isSel ? ' is-selected' : '') + (ap.live ? ' is-live' : ''),
					'data-wall-app': ap.key,
					'click': function() { self.toggleAppFilter(ap); }
				}, [
					E('div', { 'class': 'zsa-app-card-top' }, [
						makeAppIcon(ap.app_id, ap.app_name, ap.cat_id, 36, self.iconPack),
						E('div', { 'class': 'zsa-app-card-main' }, [
							E('div', { 'class': 'zsa-app-card-name' }, [
								ap.live ? E('span', { 'class': 'zsa-pulse' }) : '',
								E('span', { 'style': 'overflow:hidden;text-overflow:ellipsis;' }, ap.app_name)
							]),
							E('div', { 'class': 'zsa-app-card-devs', 'title': ap.deviceNames.join(', ') }, devText || (ap.devices + ' 台设备'))
						])
					]),
					E('div', { 'class': 'zsa-app-card-foot' }, [
						E('span', { 'class': 'zsa-app-card-dur' }, '时长 ' + fmtShortDuration(ap.active_sec)),
						E('span', { 'class': 'zsa-app-card-bytes' }, fmtBytes(ap.bytes))
					])
				]);
			}))
		]);
	},

	buildDonutChart: function(vm) {
		var self = this;
		var isAppMode = (this.donutMode !== 'cat');
		var items = [];
		var total = 0;
		var selectedId = null;
		var centerTop = '';
		var centerVal = '';
		var centerSub = '';

		if (isAppMode) {
			var top = (vm.topApps || []).slice(0, 7);
			var topSum = 0;
			top.forEach(function(ap) {
				topSum += ap.bytes;
				items.push({
					id: ap.key,
					label: ap.app_name,
					color: ap.brand.bg,
					value: ap.bytes,
					app: ap,
					clickable: true
				});
			});
			var rest = Math.max(0, (vm.totalNamedBytes || topSum) - topSum);
			if (rest > 0) {
				items.push({ id: '__other_apps__', label: '其余已识别应用', color: '#94a3b8', value: rest, clickable: false });
			}
			total = topSum + rest;
			selectedId = this.appFilter ? (this.appFilter.key || (items.find(function(x) { return x.label === self.appFilter.name; }) || {}).id || null) : null;
			var selApp = selectedId ? items.find(function(x) { return x.id === selectedId; }) : null;
			centerTop = selApp ? selApp.label : '已识别应用流量';
			centerVal = selApp
				? (total > 0 ? Math.round((selApp.value / total) * 100) + '%' : '0%')
				: fmtBytes(total);
			centerSub = selApp ? fmtBytes(selApp.value) : (vm.topApps.length + ' 项具体应用');
		} else {
			var cats = vm.lanCats || [];
			total = vm.totalCatBytes || 0;
			items = cats.map(function(c) {
				var ci = catInfo(c.cat_id);
				return { id: String(c.cat_id), label: c.name, color: ci.color, value: c.bytes, cat_id: c.cat_id, clickable: true };
			});
			selectedId = (this.catFilter !== null) ? String(this.catFilter) : null;
			var selCat = selectedId ? items.find(function(x) { return x.id === selectedId; }) : null;
			centerTop = selCat ? selCat.label : '全网今日流量';
			centerVal = selCat
				? (total > 0 ? Math.round((selCat.value / total) * 100) + '%' : '0%')
				: fmtBytes(total || (vm.totalRxBytes + vm.totalTxBytes));
			centerSub = selCat ? fmtBytes(selCat.value) : (cats.length + ' 个分类');
		}

		var onSliceClick = function(it) {
			if (isAppMode && it.app) self.toggleAppFilter(it.app);
			else if (!isAppMode && it.cat_id !== undefined) self.toggleCatFilter(it.cat_id);
		};

		var svg = buildRingSvg(
			items, total, 152, 18, selectedId, onSliceClick,
			centerTop, centerVal, centerSub,
			isAppMode ? '具体应用流量占比环形图' : '应用分类流量占比环形图'
		);

		var legendRows = items.slice(0, 7).map(function(it) {
			var pct = total > 0 ? Math.round((it.value / total) * 100) : 0;
			var isSel = (selectedId !== null && String(selectedId) === String(it.id));
			return E('div', {
				'class': 'zsa-leg-row' + (isSel ? ' is-selected' : ''),
				'data-legend-id': String(it.id),
				'click': it.clickable ? function() { onSliceClick(it); } : null
			}, [
				isAppMode && it.app
					? makeAppIcon(it.app.app_id, it.app.app_name, it.app.cat_id, 18, self.iconPack)
					: (isAppMode
						? E('span', { 'class': 'zsa-dot', 'style': 'background:' + it.color + ';' })
						: makeCatIcon(it.cat_id, 14)),
				E('span', { 'class': 'zsa-leg-name' }, it.label),
				E('span', { 'class': 'zsa-leg-val' }, fmtBytes(it.value) + ' · ' + pct + '%')
			]);
		});

		return E('div', { 'class': 'zsa-chart-box' }, [
			E('div', { 'class': 'zsa-chart-head' }, [
				E('span', { 'class': 'zsa-chart-title' }, isAppMode ? '具体应用流量占比' : '全网应用分类占比'),
				E('div', { 'class': 'zsa-seg', 'role': 'tablist' }, [
					E('button', {
						'type': 'button',
						'class': 'zsa-seg-btn' + (isAppMode ? ' is-active' : ''),
						'data-donut-mode': 'app',
						'click': function() {
							self.donutMode = 'app';
							if (self.viewModel) self.patchDynamic(self.viewModel);
						}
					}, '按具体应用'),
					E('button', {
						'type': 'button',
						'class': 'zsa-seg-btn' + (!isAppMode ? ' is-active' : ''),
						'data-donut-mode': 'cat',
						'click': function() {
							self.donutMode = 'cat';
							if (self.viewModel) self.patchDynamic(self.viewModel);
						}
					}, '按分类')
				])
			]),
			items.length ? E('div', { 'class': 'zsa-donut-wrap' }, [
				svg,
				E('div', { 'class': 'zsa-donut-legend' }, legendRows)
			]) : E('div', { 'class': 'zsa-empty' }, '暂未识别到具体应用流量')
		]);
	},

	buildTopAppsChart: function(vm) {
		var self = this;
		var byDur = (this.barMode === 'duration');
		var srcList = byDur ? (vm.topAppsByDur || []) : (vm.topApps || []);
		var top = srcList.slice(0, 7);
		var maxVal = top.length ? Math.max(1, byDur ? top[0].active_sec : top[0].bytes) : 1;
		var totalVal = byDur
			? Math.max(1, vm.totalNamedDur || 1)
			: Math.max(1, vm.totalCatBytes || (vm.totalRxBytes + vm.totalTxBytes) || 1);

		var rows = top.map(function(ap, idx) {
			var curVal = byDur ? ap.active_sec : ap.bytes;
			var barPct = Math.max(3, Math.round((curVal / maxVal) * 100));
			var sharePct = Math.min(100, Math.round((curVal / totalVal) * 100));
			var isSel = !!(self.appFilter && (self.appFilter.key ? self.appFilter.key === ap.key : self.appFilter.name === ap.app_name));

			return E('div', {
				'class': 'zsa-bar-row' + (isSel ? ' is-selected' : ''),
				'data-app-key': ap.key,
				'click': function() { self.toggleAppFilter(ap); }
			}, [
				E('span', { 'class': 'zsa-rank' + (idx < 3 ? ' is-top' : '') }, String(idx + 1)),
				makeAppIcon(ap.app_id, ap.app_name, ap.cat_id, 24, self.iconPack),
				E('div', { 'class': 'zsa-bar-mid' }, [
					E('div', { 'class': 'zsa-bar-top' }, [
						ap.live ? E('span', { 'class': 'zsa-pulse' }) : '',
						E('span', { 'class': 'zsa-bar-name' }, ap.app_name),
						E('span', { 'class': 'zsa-bar-meta' }, (byDur ? fmtBytes(ap.bytes) : fmtShortDuration(ap.active_sec)) + ' · ' + ap.devices + '台')
					]),
					E('div', { 'class': 'zsa-bar-track' }, [
						E('div', { 'class': 'zsa-bar-fill', 'style': 'width:' + barPct + '%;background:' + ap.brand.bg + ';' })
					])
				]),
				E('div', { 'class': 'zsa-bar-stat' }, [
					E('div', {}, byDur ? fmtShortDuration(ap.active_sec) : fmtBytes(ap.bytes)),
					E('div', { 'class': 'zsa-bar-pct' }, sharePct + '%')
				])
			]);
		});

		return E('div', { 'class': 'zsa-chart-box' }, [
			E('div', { 'class': 'zsa-chart-head' }, [
				E('span', { 'class': 'zsa-chart-title' }, '热门具体应用排行' + (top.length ? (' Top ' + top.length) : '')),
				E('div', { 'class': 'zsa-seg', 'role': 'tablist' }, [
					E('button', {
						'type': 'button',
						'class': 'zsa-seg-btn' + (!byDur ? ' is-active' : ''),
						'data-bar-mode': 'bytes',
						'click': function() {
							self.barMode = 'bytes';
							if (self.viewModel) self.patchDynamic(self.viewModel);
						}
					}, '按流量'),
					E('button', {
						'type': 'button',
						'class': 'zsa-seg-btn' + (byDur ? ' is-active' : ''),
						'data-bar-mode': 'duration',
						'click': function() {
							self.barMode = 'duration';
							if (self.viewModel) self.patchDynamic(self.viewModel);
						}
					}, '按使用时长')
				])
			]),
			top.length ? E('div', { 'class': 'zsa-bar-list' }, rows)
				: E('div', { 'class': 'zsa-empty' }, '暂未识别到具名应用流量')
		]);
	},

	buildLan24hTrend: function(vm) {
		if (!this.show24h || !vm.available) return E([]);
		return E('div', { 'class': 'zsa-trend-box' }, [
			E('div', { 'class': 'zsa-chart-head', 'style': 'margin-bottom:6px;' }, [
				E('span', { 'class': 'zsa-chart-title' }, '全网 24 小时流量活跃趋势'),
				E('span', { 'class': 'zsa-chart-hint zsa-mono' },
					'当前时段 ' + fmtSlotRange(vm.cur_slot) + ' · 单段峰值 ' + fmtBytes(vm.lanPeakSlot))
			]),
			buildSlotsSvg(vm.lanSlots, vm.cur_slot, 840, 48, '#5968d6'),
			E('div', { 'class': 'zsa-axis' }, [
				E('span', {}, '00:00'),
				E('span', {}, '06:00'),
				E('span', {}, '12:00'),
				E('span', {}, '18:00'),
				E('span', {}, '24:00')
			])
		]);
	},

	toggleCatFilter: function(catId) {
		var cid = Number(catId);
		this.catFilter = (this.catFilter !== null && Number(this.catFilter) === cid) ? null : cid;
		this.appFilter = null;
		if (this.viewModel) this.patchDynamic(this.viewModel);
	},

	toggleAppFilter: function(ap) {
		var same = !!(this.appFilter && (this.appFilter.key ? this.appFilter.key === ap.key : this.appFilter.name === ap.app_name));
		if (same) {
			this.appFilter = null;
		} else {
			this.appFilter = { key: ap.key, name: ap.app_name };
			this.catFilter = null;
		}
		if (this.viewModel) this.patchDynamic(this.viewModel);
	},

	renderActiveFilterTags: function() {
		var self = this;
		if (!this.activeTagWrapEl) return;
		var tags = [];
		if (this.catFilter !== null) {
			var ci = catInfo(this.catFilter);
			tags.push(E('button', {
				'type': 'button',
				'class': 'zsa-chip is-filter-tag',
				'click': function() {
					self.catFilter = null;
					if (self.viewModel) self.patchDynamic(self.viewModel);
				}
			}, '分类: ' + ci.name + ' ✕'));
		}
		if (this.appFilter) {
			tags.push(E('button', {
				'type': 'button',
				'class': 'zsa-chip is-filter-tag',
				'click': function() {
					self.appFilter = null;
					if (self.viewModel) self.patchDynamic(self.viewModel);
				}
			}, '应用: ' + this.appFilter.name + ' ✕'));
		}
		dom.content(this.activeTagWrapEl, tags);
	},

	buildDeviceMiniDonut: function(c) {
		var self = this;
		var named = (c.namedApps || []).slice().sort(function(a, b) { return b.bytes - a.bytes; });
		var top = named.slice(0, 5);
		var topSum = 0;
		var items = top.map(function(ap) {
			topSum += ap.bytes;
			return { id: ap.key, label: ap.app_name, color: ap.brand.bg, value: ap.bytes, app: ap, clickable: false };
		});
		var rest = Math.max(0, c.total_bytes - topSum);
		if (rest > 0 && items.length) {
			items.push({ id: '__rest__', label: '其他流量', color: '#94a3b8', value: rest, clickable: false });
		}
		var total = topSum + rest;
		if (!items.length || total <= 0)
			return E('div', { 'class': 'zsa-empty', 'style': 'padding:8px;' }, '暂无具体应用占比');

		var svg = buildRingSvg(items, total, 108, 14, null, null, '', fmtBytes(c.total_bytes), named.length + ' 项应用', c.displayName + ' 具体应用占比图');
		return E('div', { 'class': 'zsa-donut-wrap', 'style': 'gap:10px;' }, [
			svg,
			E('div', { 'class': 'zsa-donut-legend', 'style': 'flex:1 1 110px;gap:3px;' }, items.slice(0, 5).map(function(it) {
				var pct = total > 0 ? Math.round((it.value / total) * 100) : 0;
				return E('div', { 'class': 'zsa-leg-row', 'style': 'padding:2px 4px;cursor:default;' }, [
					it.app ? makeAppIcon(it.app.app_id, it.app.app_name, it.app.cat_id, 16, self.iconPack)
						: E('span', { 'class': 'zsa-dot', 'style': 'background:' + it.color + ';' }),
					E('span', { 'class': 'zsa-leg-name', 'style': 'font-size:11.5px;' }, it.label),
					E('span', { 'class': 'zsa-leg-val' }, pct + '%')
				]);
			}))
		]);
	},

	buildDetailRow: function(c, curSlot) {
		var self = this;
		var appRows = c.apps.length ? c.apps.map(function(ap) {
			var ci = catInfo(ap.cat_id);
			var share = c.total_bytes > 0 ? Math.min(100, Math.round((ap.bytes / c.total_bytes) * 100)) : 0;
			var barColor = isNamedApp(ap) ? ap.brand.bg : ci.color;
			return E('tr', {}, [
				E('td', {}, E('span', { 'class': 'zsa-app-cell' }, [
					isNamedApp(ap) ? makeAppIcon(ap.app_id, ap.app_name, ap.cat_id, 18, self.iconPack) : makeCatIcon(ap.cat_id, 14),
					ap.live ? E('span', { 'class': 'zsa-pulse' }) : '',
					E('span', { 'style': 'font-weight:' + (ap.live ? '700' : '500') + ';' }, ap.app_name)
				])),
				E('td', {}, makePill(ap.cat_name, ci.tone)),
				E('td', { 'class': 'zsa-mono' }, fmtDuration(ap.active_sec)),
				E('td', { 'class': 'zsa-mono' }, String(ap.hits)),
				E('td', { 'class': 'zsa-mono' }, [
					E('span', { 'class': 'zsa-share-bar' }, [
						E('span', { 'class': 'zsa-share-fill', 'style': 'width:' + Math.max(2, share) + '%;background:' + barColor + ';' })
					]),
					E('span', {}, fmtBytes(ap.bytes) + ' (' + share + '%)')
				])
			]);
		}) : [E('tr', {}, [E('td', { 'colspan': '5', 'class': 'zsa-empty' }, '暂无该终端的具体应用统计')])];

		return E('tr', { 'class': 'zsa-detail-row' }, [
			E('td', { 'colspan': '5' }, [
				E('div', { 'class': 'zsa-detail-grid' }, [
					E('div', {}, [
						E('div', { 'class': 'zsa-detail-title' }, [
							E('span', {}, '已识别具体应用明细（共 ' + c.apps.length + ' 项）'),
							E('span', { 'class': 'zsa-mono' }, c.mac)
						]),
						E('table', { 'class': 'zsa-mini-table' }, [
							E('thead', {}, [
								E('tr', {}, [
									E('th', {}, '应用名称'),
									E('th', {}, '分类'),
									E('th', {}, '使用时长'),
									E('th', {}, '命中'),
									E('th', {}, '累计流量与占比')
								])
							]),
							E('tbody', {}, appRows)
						])
					]),
					E('div', { 'class': 'zsa-detail-side' }, [
						E('div', { 'class': 'zsa-detail-panel' }, [
							E('div', { 'class': 'zsa-detail-title' }, [
								E('span', {}, '终端应用分布环形图'),
								E('span', { 'class': 'zsa-mono' }, c.namedApps.length + ' 项具名应用')
							]),
							this.buildDeviceMiniDonut(c)
						]),
						E('div', { 'class': 'zsa-detail-panel' }, [
							E('div', { 'class': 'zsa-detail-title' }, [
								E('span', {}, '终端 24 小时流量分布'),
								E('span', { 'class': 'zsa-mono' }, '↓ ' + fmtBytes(c.rx_bytes) + ' / ↑ ' + fmtBytes(c.tx_bytes))
							]),
							buildSlotsSvg(c.slots, curSlot, 280, 62, '#5968d6'),
							E('div', { 'class': 'zsa-axis' }, [
								E('span', {}, '00:00'),
								E('span', {}, '06:00'),
								E('span', {}, '12:00'),
								E('span', {}, '18:00'),
								E('span', {}, '24:00')
							])
						])
					])
				])
			])
		]);
	},

	buildTable: function() {
		var self = this;
		var vm = this.viewModel || { available: false, clients: [] };
		if (!vm.available) {
			if (this.countEl) this.countEl.textContent = '未就绪';
			return E('div', { 'class': 'zsa-empty' },
				vm.error ? ('暂无法读取终端应用统计：' + vm.error) : '智能流控终端应用统计尚未就绪，请在「光猫模块 → 硬件加速」确认 SQM 已启用。');
		}

		var q = String(this.searchQuery || '').trim().toLowerCase();
		var fl = this.filterKey || 'all';
		var cf = this.catFilter;
		var af = this.appFilter;

		var filtered = vm.clients.filter(function(c) {
			if (fl === 'active' && !c.is_active) return false;
			if (fl === 'game' && !c.has_game) return false;
			if (fl === 'media' && !c.has_media) return false;
			if (fl === 'p2p' && !(c.is_p2p || c.is_pcdn)) return false;
			if (cf !== null) {
				var hasCat = c.cat_summary.some(function(cs) { return Number(cs.cat_id) === Number(cf) && Number(cs.bytes) > 0; }) ||
					c.apps.some(function(ap) { return Number(ap.cat_id) === Number(cf); });
				if (!hasCat) return false;
			}
			if (af) {
				var hasApp = c.apps.some(function(ap) {
					return af.key ? (ap.key === af.key) : (ap.app_name === af.name);
				});
				if (!hasApp) return false;
			}
			if (q) {
				var hay = (c.hostname + ' ' + c.ip + ' ' + c.mac + ' ' +
					c.namedApps.map(function(a) { return a.app_name + ' ' + a.cat_name; }).join(' ')).toLowerCase();
				if (hay.indexOf(q) === -1) return false;
			}
			return true;
		});

		if (this.countEl) {
			this.countEl.textContent = filtered.length === vm.clients.length
				? ('共 ' + vm.clients.length + ' 台')
				: ('匹配 ' + filtered.length + ' / ' + vm.clients.length + ' 台');
		}

		if (!filtered.length) {
			return E('div', { 'class': 'zsa-empty' },
				vm.clients.length ? '当前筛选或搜索条件下无匹配终端。' : '当前暂无已记录的在线终端流量。');
		}

		var rows = [];
		filtered.forEach(function(c) {
			var expanded = self.expandedMac === c.mac;
			var devBadges = [];
			if (c.is_p2p) devBadges.push(makePill('P2P', 'err'));
			if (c.is_pcdn) devBadges.push(makePill('PCDN', 'err'));

			var topApps = c.namedApps.slice(0, 3);
			var appNodes = topApps.length ? topApps.map(function(ap) {
				var ci = catInfo(ap.cat_id);
				return E('span', {
					'class': 'zsa-pill is-' + ci.tone + (ap.live ? ' zsa-app-live' : ''),
					'title': ap.app_name + ' · ' + ap.cat_name + ' · 时长 ' + fmtDuration(ap.active_sec) + ' · ' + fmtBytes(ap.bytes)
				}, [
					makeAppIcon(ap.app_id, ap.app_name, ap.cat_id, 18, self.iconPack),
					ap.live ? E('span', { 'class': 'zsa-pulse' }) : '',
					E('span', {}, ap.app_name)
				]);
			}) : [E('span', { 'class': 'zsa-dim' }, '暂无具名应用')];

			if (c.namedApps.length > 3)
				appNodes.push(makePill('+' + (c.namedApps.length - 3), 'muted'));

			rows.push(E('tr', {
				'class': 'zsa-row' + (expanded ? ' is-expanded' : ''),
				'click': function() {
					self.expandedMac = (self.expandedMac === c.mac) ? null : c.mac;
					if (self.tableWrapEl) dom.content(self.tableWrapEl, self.buildTable());
				}
			}, [
				E('td', {}, E('div', { 'class': 'zsa-dev-cell' }, [
					E('span', { 'class': 'zsa-chev' }, expanded ? '▾' : '▸'),
					makeDeviceBadge(c.hostname),
					E('div', { 'class': 'zsa-dev-info' }, [
						E('div', { 'class': 'zsa-dev-head' }, [
							E('span', { 'class': 'zsa-dot ' + (c.is_active ? 'is-live' : 'is-idle') }),
							E('span', { 'class': 'zsa-dev-name' }, c.displayName)
						].concat(devBadges)),
						E('div', { 'class': 'zsa-dev-meta' }, (c.ip ? (c.ip + ' · ') : '') + fmtIdle(c.idle_sec))
					])
				])),
				E('td', {}, E('div', { 'class': 'zsa-app-list' }, appNodes)),
				E('td', { 'class': 'zsa-mono' }, vm.hasDelta ? [
					E('div', { 'class': c.dl_bps >= 1024 ? 'zsa-rate-dl' : 'zsa-dim' }, '↓ ' + fmtRate(c.dl_bps)),
					E('div', { 'class': c.ul_bps >= 1024 ? 'zsa-rate-ul' : 'zsa-dim' }, '↑ ' + fmtRate(c.ul_bps))
				] : [
					E('div', { 'class': 'zsa-dim' }, '采样中…')
				]),
				E('td', { 'class': 'zsa-mono' }, [
					E('div', {}, '↓ ' + fmtBytes(c.rx_bytes) + ' · ↑ ' + fmtBytes(c.tx_bytes)),
					buildMiniCatBar(c.cat_summary)
				]),
				E('td', {}, buildSlotsSvg(c.slots, vm.cur_slot, 96, 22, '#5968d6'))
			]));

			if (expanded)
				rows.push(self.buildDetailRow(c, vm.cur_slot));
		});

		return E('table', { 'class': 'zsa-table' }, [
			E('thead', {}, [
				E('tr', {}, [
					E('th', {}, '终端设备（点击展开应用图表）'),
					E('th', {}, '当前 / 近期具体应用'),
					E('th', {}, '实时速率 (↓下载 / ↑上传)'),
					E('th', {}, '今日流量与分类占比'),
					E('th', {}, '24h 活跃趋势')
				])
			]),
			E('tbody', {}, rows)
		]);
	},

	patchDynamic: function(vm) {
		this.syncTheme();
		this.updateStatusPill(vm);
		this.renderActiveFilterTags();
		if (this.kpiEl) dom.content(this.kpiEl, this.buildKpiStrip(vm));
		if (this.wallEl) dom.content(this.wallEl, this.buildSpecificAppsWall(vm));
		if (this.chartsEl) {
			dom.content(this.chartsEl, vm.available ? E('div', { 'class': 'zsa-charts' }, [
				this.buildDonutChart(vm),
				this.buildTopAppsChart(vm)
			]) : E([]));
		}
		if (this.trendEl) dom.content(this.trendEl, this.buildLan24hTrend(vm));
		if (this.tableWrapEl) dom.content(this.tableWrapEl, this.buildTable());
	},

	render: function(loaded) {
		var self = this;
		ensureStyle();
		var snap = Array.isArray(loaded) ? loaded[0] : (loaded || {});
		this.iconPack = Array.isArray(loaded) ? loaded[1] : null;

		var filters = [
			{ key: 'all', label: '全部终端' },
			{ key: 'active', label: '活跃中' },
			{ key: 'game', label: '游戏对战' },
			{ key: 'media', label: '影音直播' },
			{ key: 'p2p', label: 'P2P 告警' }
		];

		this.statusPillEl = E('span', { 'class': 'zsa-pill' }, [
			E('span', { 'class': 'zsa-dot is-idle' }),
			E('span', {}, '连接中…')
		]);
		this.trendBtnEl = E('button', {
			'type': 'button',
			'class': 'zsa-link',
			'click': function() {
				self.show24h = !self.show24h;
				self.trendBtnEl.textContent = self.show24h ? '隐藏 24h 趋势' : '展开 24h 趋势';
				if (self.trendEl && self.viewModel)
					dom.content(self.trendEl, self.buildLan24hTrend(self.viewModel));
			}
		}, '隐藏 24h 趋势');

		this.kpiEl = E('div', {});
		this.wallEl = E('div', {});
		this.chartsEl = E('div', {});
		this.trendEl = E('div', {});
		this.activeTagWrapEl = E('span', { 'style': 'display:inline-flex;gap:6px;flex-wrap:wrap;' });
		this.countEl = E('span', { 'class': 'zsa-pill zsa-mono' }, '共 0 台');
		this.tableWrapEl = E('div', { 'class': 'zsa-table-wrap' });
		this.chipEls = [];

		var toolbarItems = filters.map(function(f) {
			var btn = E('button', {
				'type': 'button',
				'class': 'zsa-chip' + (self.filterKey === f.key ? ' is-active' : ''),
				'click': function() {
					self.filterKey = f.key;
					self.chipEls.forEach(function(el, idx) {
						el.className = 'zsa-chip' + (filters[idx].key === f.key ? ' is-active' : '');
					});
					dom.content(self.tableWrapEl, self.buildTable());
				}
			}, f.label);
			self.chipEls.push(btn);
			return btn;
		});

		toolbarItems.push(
			this.activeTagWrapEl,
			this.countEl,
			E('span', { 'class': 'zsa-spacer' }),
			E('input', {
				'type': 'search',
				'class': 'zsa-search',
				'placeholder': '搜索设备名 / IP / 应用名…',
				'value': this.searchQuery,
				'input': function(ev) {
					self.searchQuery = ev.currentTarget.value || '';
					dom.content(self.tableWrapEl, self.buildTable());
				}
			})
		);

		this.pageEl = E('section', { 'class': 'zsa-page', 'aria-label': '应用流量详情' }, [
			E('div', { 'class': 'zsa-header', role: 'banner' }, [
				E('div', { 'class': 'zsa-title-wrap' }, [
					E('span', { 'class': 'zsa-title-icon' }, makeSvgIcon(APP_ICON_PATHS.activity, 18, 'currentColor')),
					E('h2', { 'class': 'zsa-title' }, '应用流量'),
					this.statusPillEl
				]),
				E('div', { 'class': 'zsa-header-actions' }, [
					this.trendBtnEl
				])
			]),
			this.kpiEl,
			this.wallEl,
			this.chartsEl,
			this.trendEl,
			E('div', { 'class': 'zsa-toolbar' }, toolbarItems),
			this.tableWrapEl
		]);

		var vm = this.processSnapshot(snap || {}, Date.now());
		this.patchDynamic(vm);

		if (typeof MutationObserver === 'function' && typeof document !== 'undefined' && document.body) {
			try {
				new MutationObserver(function() { self.syncTheme(); }).observe(document.body, {
					attributes: true,
					attributeFilter: ['theme', 'data-theme', 'class']
				});
			} catch (e) { /* ignore */ }
		}

		if (poll && typeof poll.add === 'function') {
			poll.add(function() {
				if (typeof document !== 'undefined' && document.hidden)
					return Promise.resolve();
				return self.fetchSnapshot().then(function(nextSnap) {
					var nextVm = self.processSnapshot(nextSnap || {}, Date.now());
					self.patchDynamic(nextVm);
				});
			}, 5);
		}

		return this.pageEl;
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
