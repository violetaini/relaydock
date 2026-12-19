package bot

import (
	"context"
	stdhtml "html"
	"net/http"
	"strings"
	"time"
)

// webAppPage 返回 Mini App 单页(自包含,引 Telegram WebApp SDK)。
// __DEVPREVIEW__ 注入:仅 webapp_dev_preview=true 且请求来自 loopback 时使用本地预览哨兵,生产为 false。
// __THEME__ 注入:跟随主控「默认主题」,anime 时给 <html> 加 theme-anime 类(首屏即生效,无闪烁)。
func (s *Service) webAppPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	flag := "false"
	if s.cfg.WebAppDevPreview && isLoopbackRequest(r) {
		flag = "true"
	}
	themeClass := ""
	if s.cachedDefaultTheme(r.Context()) == "anime" {
		themeClass = "theme-anime"
	}
	html := strings.ReplaceAll(webAppHTML, "__DEVPREVIEW__", flag)
	html = strings.ReplaceAll(html, "__THEME__", themeClass)
	brandTitle := s.cachedBrandTitle(r.Context())
	if brandTitle == "" {
		brandTitle = "RelayDock"
	}
	brandHTML := stdhtml.EscapeString(brandTitle)
	html = strings.ReplaceAll(html, "__BRAND_TITLE__", brandHTML)
	html = strings.ReplaceAll(html, "__BRAND_TITLE_TEXT__", brandHTML)
	_, _ = w.Write([]byte(html))
}

func (s *Service) cachedBrandTitle(ctx context.Context) string {
	s.brandMu.Lock()
	if time.Now().Before(s.brandExp) {
		v := s.brandVal
		s.brandMu.Unlock()
		return v
	}
	s.brandMu.Unlock()

	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	v, err := s.client.GetBrandTitle(cctx)
	if err != nil {
		s.brandMu.Lock()
		defer s.brandMu.Unlock()
		return s.brandVal
	}
	s.brandMu.Lock()
	s.brandVal = v
	s.brandExp = time.Now().Add(60 * time.Second)
	s.brandMu.Unlock()
	return v
}

// cachedDefaultTheme 取主控默认主题,带 60s 缓存 —— 避免每次开面板都打一次主控。
// 主控不可达时退化为上次缓存值(初始为空 = 默认外观),不阻塞页面渲染。
func (s *Service) cachedDefaultTheme(ctx context.Context) string {
	s.themeMu.Lock()
	if time.Now().Before(s.themeExp) {
		v := s.themeVal
		s.themeMu.Unlock()
		return v
	}
	s.themeMu.Unlock()

	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	v, err := s.client.GetDefaultTheme(cctx)
	if err != nil {
		s.themeMu.Lock()
		defer s.themeMu.Unlock()
		return s.themeVal
	}
	s.themeMu.Lock()
	s.themeVal = v
	s.themeExp = time.Now().Add(60 * time.Second)
	s.themeMu.Unlock()
	return v
}

// Mini App 的基础色和 anime 变体与 RelayDock 控制台保持一致。
const webAppHTML = `<!DOCTYPE html>
<html lang="zh" class="__THEME__">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>__BRAND_TITLE_TEXT__ · 我的面板</title>
<script src="https://telegram.org/js/telegram-web-app.js"></script>
<style>
:root{
 --brand:#c75135;--brand-soft:#fff0eb;--ok:#16805a;--warn:#b83d49;--unknown:#7b8882;--radius:.5rem;
 --bg:#edf2f0;--text:#18201c;--card:#ffffff;--muted:#596761;--border:#d6dfdb;
}
html.dark{
 --brand:#ef8f70;--brand-soft:#422a22;
 --bg:#111613;--text:#edf3f0;--card:#19201d;--muted:#b5c1bc;--border:#34403a;
}
/* anime 主题跟随主控设置。 */
html.theme-anime{
 --brand:#d75f70;--brand-soft:#ffe2e7;--radius:.5rem;
 --bg:#fff7f8;--text:#2a1b1e;--card:#fffdfd;--muted:#795d62;--border:#efd4d9;
}
html.dark.theme-anime{
 --brand:#ef8292;--brand-soft:#3a2026;
 --bg:#171112;--text:#f5edef;--card:#26191c;--muted:#c9adb3;--border:#493239;
}
*{box-sizing:border-box}html,body{margin:0}
body{font-family:'Inter',-apple-system,system-ui,"PingFang SC","Microsoft YaHei",sans-serif;background:var(--bg);color:var(--text);padding-bottom:66px;}
header{position:sticky;top:0;z-index:10;background:var(--bg);border-bottom:1px solid var(--border);padding:10px 16px;display:flex;align-items:center;gap:10px;}
header .logo{height:26px;width:26px;display:block;flex:0 0 auto}
header .sub{font-size:11px;color:var(--muted);margin-left:auto}
.brand{font-size:18px;font-weight:700;display:inline-flex;align-items:baseline;line-height:1}
main{padding:12px 14px}
.card{background:var(--card);border:1px solid var(--border);border-radius:var(--radius);padding:12px 14px;margin-bottom:10px;}
.title{font-size:12px;color:var(--muted);margin:0 0 7px;letter-spacing:.3px;}
.row{display:flex;justify-content:space-between;align-items:center;margin:4px 0;font-size:15px;}
.big{font-size:22px;font-weight:700;line-height:1.1}
.bar{height:8px;border-radius:6px;background:var(--brand-soft);overflow:hidden;margin:8px 0 0;}
.bar>i{display:block;height:100%;background:var(--brand);}
.muted{color:var(--muted);font-size:13px}
.sub{display:flex;justify-content:space-between;align-items:center;gap:8px;margin:10px 0}
.sub .u{font-size:12px;color:var(--muted);word-break:break-all;flex:1}
.btn{background:var(--brand);color:#fff;border:0;border-radius:8px;padding:7px 13px;font-size:13px;white-space:nowrap}
.inp{width:100%;margin:6px 0;padding:11px 12px;font-size:15px;border:1px solid var(--border);border-radius:8px;background:var(--bg);color:var(--text);outline:none}
.inp:focus{border-color:var(--brand)}
.seg{display:flex;gap:6px;margin:6px 0}
.seg button{flex:1;padding:8px;border:1px solid var(--border);border-radius:8px;background:var(--bg);color:var(--text);font-size:13px}
.seg button.active{background:var(--brand);color:#fff;border-color:var(--brand)}
.badge{font-size:11px;background:var(--brand);color:#fff;border-radius:6px;padding:1px 6px;margin-left:6px}
.warn{color:var(--warn)}
.dot{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:7px;vertical-align:middle}
.st{display:flex;align-items:center;justify-content:space-between;padding:9px 0;border-bottom:1px solid var(--border)}
.st:last-child{border-bottom:0}
.qm{display:inline-flex;width:9px;height:9px;margin-right:7px;align-items:center;justify-content:center;font-size:12px;font-weight:700;color:var(--unknown)}
.stlabel{font-size:12px}
.xsw{position:relative;width:42px;height:24px;border:0;border-radius:999px;background:var(--unknown);padding:0;transition:background .2s;flex:0 0 auto}
.xsw::after{content:"";position:absolute;top:3px;left:3px;width:18px;height:18px;border-radius:50%;background:#fff;box-shadow:0 1px 3px rgba(0,0,0,.25);transition:transform .2s}
.xsw.on{background:var(--ok)}
.xsw.on::after{transform:translateX(18px)}
.xsw:disabled{opacity:.45}
.xctl{display:flex;align-items:center;gap:9px}
#notice{text-align:center;color:var(--muted);padding:70px 24px;line-height:1.8}
.hide{display:none}
nav{position:fixed;left:0;right:0;bottom:0;display:flex;background:var(--card);border-top:1px solid var(--border);padding-bottom:env(safe-area-inset-bottom)}
nav button{flex:1;background:none;border:0;padding:8px 0 10px;color:var(--muted);display:flex;flex-direction:column;align-items:center;gap:3px;font-size:11px}
nav button.active{color:var(--brand)}
nav svg{width:22px;height:22px}
</style>
</head>
<body>
<header>
  <img id="logo" class="logo" src="/api/tg-webapp/logo-light" alt="__BRAND_TITLE_TEXT__">
  <span class="brand">__BRAND_TITLE__</span>
  <span class="sub">我的面板</span>
</header>
<div id="notice" class="hide">请在 Telegram 里通过机器人菜单按钮打开本页面。</div>
<main id="app" class="hide">
  <div id="view-home"></div>
  <div id="view-traffic" class="hide"></div>
  <div id="view-status" class="hide"></div>
  <div id="view-invites" class="hide"></div>
  <div id="view-users" class="hide"></div>
</main>
<nav id="nav" class="hide">
  <button data-v="home" class="active" onclick="__tab('home')">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 10l9-7 9 7v9a2 2 0 0 1-2 2h-4v-6H9v6H5a2 2 0 0 1-2-2z"/></svg>
    <span>主页</span>
  </button>
  <button data-v="traffic" onclick="__tab('traffic')">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 19V5M4 19h16M8 19v-6M12 19V9M16 19v-9M20 19V7"/></svg>
    <span>流量</span>
  </button>
  <button data-v="status" onclick="__tab('status')">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 12h4l3 8 4-16 3 8h4"/></svg>
    <span>状态</span>
  </button>
  <button id="nav-invites" data-v="invites" class="hide" onclick="__tab('invites')">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 4h16v16H4z"/><path d="M4 9h16M9 4v5"/></svg>
    <span>兑换码</span>
  </button>
  <button id="nav-users" data-v="users" class="hide" onclick="__tab('users')">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87M16 3.13a4 4 0 0 1 0 7.75"/></svg>
    <span>用户</span>
  </button>
</nav>
<script>
var tg = window.Telegram && window.Telegram.WebApp;
function hb(n){n=Number(n)||0;if(n<1024)return n+" B";var u=["KB","MB","GB","TB"],i=-1;do{n/=1024;i++}while(n>=1024&&i<3);return n.toFixed(2)+" "+u[i];}
function esc(s){return String(s==null?"":s).replace(/[&<>\"']/g,function(c){return{"&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;","'":"&#39;"}[c];});}
// jsa returns an HTML-attribute-safe JavaScript string literal. Dynamic API
// values must not be interpolated into single-quoted inline handlers directly.
function jsa(s){return JSON.stringify(String(s==null?"":s)).replace(/[&<>\"']/g,function(c){return{"&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;","'":"&#39;"}[c];});}
// toast:纯 DOM 提示,不依赖 Telegram showPopup(6.0 老客户端不支持会抛错)
function toast(msg){var t=document.getElementById("__toast");if(!t){t=document.createElement("div");t.id="__toast";t.style.cssText="position:fixed;left:50%;bottom:78px;transform:translateX(-50%);background:rgba(0,0,0,.82);color:#fff;padding:9px 16px;border-radius:10px;font-size:14px;z-index:999;opacity:0;transition:opacity .2s;pointer-events:none;max-width:80%;text-align:center";document.body.appendChild(t);}t.textContent=msg;t.style.opacity="1";clearTimeout(window.__tt);window.__tt=setTimeout(function(){t.style.opacity="0";},1600);}
// hap:震动反馈,带版本检查 + try/catch(6.1 以下不支持)
function hap(kind,style){try{if(tg&&tg.HapticFeedback&&tg.isVersionAtLeast&&tg.isVersionAtLeast("6.1")){if(kind==="notif")tg.HapticFeedback.notificationOccurred(style);else if(kind==="sel")tg.HapticFeedback.selectionChanged();else tg.HapticFeedback.impactOccurred(style||"light");}}catch(e){}}
// copyText:健壮复制(clipboard API + execCommand 兜底)
function copyText(u){try{if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(u);return;}}catch(e){}try{var ta=document.createElement("textarea");ta.value=u;ta.style.position="fixed";ta.style.opacity="0";document.body.appendChild(ta);ta.select();document.execCommand("copy");document.body.removeChild(ta);}catch(e){}}
function setScheme(){var dark=tg?(tg.colorScheme==="dark"):window.matchMedia&&window.matchMedia("(prefers-color-scheme:dark)").matches;
 document.documentElement.classList.toggle("dark",!!dark);
 var lg=document.getElementById("logo");if(lg)lg.src=dark?"/api/tg-webapp/logo-dark":"/api/tg-webapp/logo-light";}
function copy(u){hap("impact","light");copyText(u);toast("已复制订阅链接");}
window.__copy=copy;
// 客户端选择(value=主控订阅 ?t= 参数,与 RelayDock 前端口径一致)
var CLIENTS=[["auto","自动识别"],["clash","Clash / Mihomo"],["clashmeta","Clash.Meta"],["sing-box","sing-box"],["shadowrocket","Shadowrocket"],["surge","Surge"],["surgemac","Surge Mac"],["loon","Loon"],["stash","Stash"],["qx","QuantumultX"],["surfboard","Surfboard"],["v2ray","V2Ray"],["uri","通用 URI"]];
function subURL(i,base){var t=document.getElementById("cli-"+i).value;return base+(base.indexOf("?")>=0?"&":"?")+"t="+encodeURIComponent(t);}
function __subcopy(i,base){copy(subURL(i,base));}
window.__subcopy=__subcopy;
function __tab(v){hap("sel");
 ["home","traffic","status","invites","users"].forEach(function(x){document.getElementById("view-"+x).classList.toggle("hide",x!==v);});
 document.querySelectorAll("#nav button").forEach(function(b){b.classList.toggle("active",b.getAttribute("data-v")===v);});
 if(v==="invites"&&!window.__invLoaded){loadInvites();}
 if(v==="users"&&!window.__usersLoaded){loadUsers();}}
window.__tab=__tab;

function chart(hist){
 hist=(hist||[]).filter(function(d){return d&&d.date;});
 if(!hist.length)return '';
 var max=0;hist.forEach(function(d){if(d.used_gb>max)max=d.used_gb;});if(max<=0)max=1;
 var bw=Math.max(3,Math.floor((300-hist.length*2)/hist.length)),H=80,W=hist.length*(bw+2);
 var bars="";hist.forEach(function(d,i){var hh=Math.max(1,d.used_gb/max*H);bars+='<rect x="'+(i*(bw+2))+'" y="'+(H-hh)+'" width="'+bw+'" height="'+hh+'" rx="1" fill="var(--brand)"></rect>';});
 var total=hist.reduce(function(a,d){return a+(d.used_gb||0);},0);
 var h='<div class="card"><div class="title">每日流量(本周期)</div>';
 h+='<svg viewBox="0 0 '+W+' '+H+'" preserveAspectRatio="none" style="width:100%;height:80px">'+bars+'</svg>';
 h+='<div class="row"><span class="muted">'+esc(hist[0].date.slice(5))+' ~ '+esc(hist[hist.length-1].date.slice(5))+'</span><span class="muted">峰值 '+max.toFixed(2)+' GB · 累计 '+total.toFixed(2)+' GB</span></div></div>';
 return h;
}
function renderRegister(){
 var h='<div class="card"><div class="title">注册并绑定账号</div>';
 h+='<div class="muted" style="margin-bottom:10px">输入兑换码、设置用户名和密码,注册成功后自动绑定当前 Telegram。</div>';
 h+='<select id="r-mode" class="inp" onchange="__registerMode()"><option value="register">注册新账号</option><option value="bind">绑定已有账号</option></select>';
 h+='<input id="r-code" class="inp" placeholder="兑换码" autocapitalize="characters">';
 h+='<input id="r-user" class="inp" placeholder="用户名(3-20 位,字母、数字或短横线)">';
 h+='<input id="r-pwd" class="inp" type="password" placeholder="密码(6-64 位)">';
 h+='<div id="r-msg" class="warn" style="font-size:13px;min-height:18px;margin:4px 0"></div>';
 h+='<button id="r-submit" class="btn" style="width:100%;padding:11px" onclick="__register(this)">注册并绑定</button>';
 h+='</div>';
 return h;
}
function renderRedeem(){
 var h='<div class="card"><div class="title">兑换码续期</div>';
 h+='<div style="display:flex;gap:8px"><input id="rd-code" class="inp" style="margin:0;flex:1" placeholder="输入兑换码" autocapitalize="characters">';
 h+='<button class="btn" onclick="__redeem(this)">兑换</button></div>';
 h+='<div id="rd-msg" style="font-size:13px;min-height:18px;margin:6px 0 0"></div>';
 h+='</div>';
 return h;
}
function __redeem(btn){
 var code=(document.getElementById("rd-code").value||"").trim();
 var msg=document.getElementById("rd-msg");msg.className="";msg.style.color="var(--muted)";
 if(!code){msg.style.color="var(--warn)";msg.textContent="请输入兑换码";return;}
 btn.disabled=true;btn.textContent="兑换中...";
 fetch("/api/tg-webapp/redeem",{method:"POST",headers:{"Content-Type":"application/json","X-Telegram-Init-Data":window.__init},body:JSON.stringify({code:code})})
  .then(function(r){return r.json().then(function(j){return{ok:r.ok,j:j};});})
  .then(function(res){btn.disabled=false;btn.textContent="兑换";
   if(!res.ok){msg.style.color="var(--warn)";msg.textContent=res.j.error||"兑换失败";return;}
   hap("notif","success");
   msg.style.color="var(--ok)";msg.textContent="续期成功,到期 "+(res.j.end_date||"");
   load();})
  .catch(function(){btn.disabled=false;btn.textContent="兑换";msg.style.color="var(--warn)";msg.textContent="网络错误";});
}
window.__redeem=__redeem;
function __registerMode(){
 var bind=document.getElementById("r-mode").value==="bind";
 ["r-user","r-pwd"].forEach(function(id){document.getElementById(id).style.display=bind?"none":"";});
 document.getElementById("r-msg").textContent="";
 document.getElementById("r-submit").textContent=bind?"绑定 Telegram":"注册并绑定";
}
window.__registerMode=__registerMode;
function __register(btn){
 var bind=document.getElementById("r-mode").value==="bind";
 var action=bind?"绑定 Telegram":"注册并绑定";
 var code=(document.getElementById("r-code").value||"").trim();
 var user=(document.getElementById("r-user").value||"").trim();
 var pwd=(document.getElementById("r-pwd").value||"");
 var msg=document.getElementById("r-msg");
 if(!code){msg.textContent="请输入邀请码";return;}
 if(!bind&&(!user||!pwd)){msg.textContent="请填写邀请码、用户名和密码";return;}
 if(!bind&&!/^[a-zA-Z0-9-]{3,20}$/.test(user)){msg.textContent="用户名格式不对(3-20 位,仅字母、数字或短横线,不含下划线)";return;}
 if(!bind&&pwd.length<6){msg.textContent="密码至少 6 位";return;}
 msg.textContent="";btn.disabled=true;btn.textContent="提交中...";
 fetch("/api/tg-webapp/register",{method:"POST",headers:{"Content-Type":"application/json","X-Telegram-Init-Data":window.__init},
  body:JSON.stringify({code:code,username:bind?"":user,password:bind?"":pwd,bind_only:bind})})
  .then(function(r){return r.json().then(function(j){return{ok:r.ok,j:j};});})
  .then(function(res){
   if(!res.ok){msg.textContent=res.j.error||"注册失败";btn.disabled=false;btn.textContent=action;return;}
   hap("notif","success");
   load();
  })
  .catch(function(){msg.textContent="网络错误,请重试";btn.disabled=false;btn.textContent=action;});
}
window.__register=__register;
function renderAnnouncements(list){
 if(!list||!list.length)return "";
 var h="";
 list.forEach(function(an){
  // 被墙类用告警红,其它用品牌色左边框;标题可空
  var warn=(an.type==="node_blocked");
  h+='<div class="card" style="border-left:3px solid '+(warn?"var(--warn)":"var(--brand)")+'">';
  h+='<div class="title" style="color:'+(warn?"var(--warn)":"var(--brand)")+'">📢 '+(an.title?esc(an.title):"公告")+'</div>';
  h+='<div style="white-space:pre-wrap;line-height:1.6">'+esc(an.body||"")+'</div>';
  h+='</div>';
 });
 return h;
}
function renderHome(d){
 if(d.bound===false){if(d.is_admin)return renderAnnouncements(d.announcements)+'<div class="card"><div class="title">管理员工作台</div><div class="muted">当前 Telegram 已认证为管理员。您可点击下方「状态」、「邀请码」和「用户管理」进行运维。</div></div>'+renderRedeem();return renderAnnouncements(d.announcements)+renderRegister();}
 var h=renderAnnouncements(d.announcements),a=d.account||{};
 h+='<div class="card"><div class="row" style="margin:0"><span style="font-size:17px;font-weight:600">'+esc(a.username)+'</span><span class="muted">'+(a.role==="admin"?"管理员":"用户")+(a.is_active?"":" · 已停用")+'</span></div>';
 if(a.email)h+='<div class="muted" style="margin-top:3px">'+esc(a.email)+'</div>';
 h+='</div>';
 var t=d.traffic;
 if(t){
  var used=Number(t.cycle_used)||0;
  var dl=t.days_left!=null?Number(t.days_left):null;
  h+='<div class="card"><div class="title">流量 · '+esc(t.package_name||"未绑定套餐")+'</div>';
  h+='<div class="row" style="margin:0"><span class="muted">本周期已用</span><span class="big">'+hb(used)+'</span></div>';
  if(t.end_date||dl!=null){
   var expiry=t.end_date?'到期 '+esc(t.end_date):'';
   if(dl!=null)expiry+=(expiry?' · ':'')+(dl<0?'已过期':'剩 '+dl+' 天');
   h+='<div class="row" style="margin:6px 0 0"><span class="muted">套餐周期</span><span class="'+(dl!=null&&dl<=7?"warn":"muted")+'">'+expiry+'</span></div>';
  }
  h+='<div class="row" style="margin:4px 0 0"><span class="muted">累计</span><span class="muted">↑'+hb(t.total_up)+' ↓'+hb(t.total_down)+'</span></div>';
  h+='</div>';
 }
 var subs=d.subscriptions||[];
 h+='<div class="card"><div class="title">订阅链接</div>';
 if(!subs.length)h+='<div class="muted">暂无订阅,请联系管理员。</div>';
 subs.forEach(function(sf,i){
  if(i>0)h+='<div style="border-top:1px solid var(--border);margin:10px 0"></div>';
  h+='<div><span>'+esc(sf.name)+'</span>'+(sf["default"]?'<span class="badge">默认</span>':'')+'</div>';
  h+='<div style="display:flex;gap:6px;align-items:center;margin-top:8px">';
  h+='<select id="cli-'+i+'" class="inp" style="margin:0;flex:1;padding:9px">';
  CLIENTS.forEach(function(c){h+='<option value="'+c[0]+'">'+c[1]+'</option>';});
  h+='</select>';
	 h+='<button class="btn" onclick="__subcopy('+i+','+jsa(sf.url)+')">复制订阅</button>';
  h+='</div>';
 });
 h+='</div>';
 h+=chart(d.history);
 h+=renderRedeem();
 return h;
}
function renderTraffic(d){
 var nodes=d.nodes||[];
	if(d.is_admin)nodes=nodes.filter(function(n){return (n.used||0)>0;});
 nodes=nodes.slice().sort(function(x,y){return (y.used||0)-(x.used||0);});
 var total=nodes.reduce(function(a,n){return a+(n.used||0);},0);
 var title=d.traffic_period==="month"?"本月各节点流量":"各节点已用流量";
 var h='<div class="card"><div class="title">'+title+' · 合计 '+hb(total)+'</div>';
 if(!nodes.length)h+='<div class="muted">本周期暂无各节点流量数据。</div>';
 var max=0;nodes.forEach(function(n){if((n.used||0)>max)max=n.used;});if(max<=0)max=1;
 nodes.forEach(function(n){var pct=Math.max(2,(n.used||0)/max*100);
  h+='<div style="margin:11px 0"><div class="row" style="margin:0 0 5px"><span>'+esc(n.name)+'</span><span class="muted">'+hb(n.used)+'</span></div>';
  h+='<div class="bar" style="margin:0"><i style="width:'+pct+'%"></i></div></div>';});
 h+='</div>';
 return h;
}
function renderStatus(d){
 var ns=d.node_status||[];
 var on=ns.filter(function(n){return n.status==="online";}).length;
 var kind=d.status_kind==="server"?"服务器":"节点";
 var adminServers=d.is_admin&&d.status_kind==="server";
 var title=d.status_error?kind+'状态 · 暂不可用':kind+'状态 · 在线 '+on+'/'+ns.length;
 var h='<div class="card"><div class="title">'+title+'</div>';
	if(d.status_error)h+='<div class="muted">'+esc(d.status_error)+'</div>';
	else if(!ns.length)h+='<div class="muted">暂无'+kind+'。</div>';
 ns.forEach(function(n){var ic,lb,col;
  if(n.status==="online"){ic='<span class="dot" style="background:var(--ok)"></span>';lb="在线";col="var(--ok)";}
  else if(n.status==="unknown"){ic='<span class="qm">?</span>';lb="外部";col="var(--unknown)";}
  else{ic='<span class="dot" style="background:var(--warn)"></span>';lb="离线";col="var(--warn)";}
  h+='<div class="st"><span>'+ic+esc(n.name)+' <span class="muted">'+esc(n.protocol||"")+'</span></span>';
  if(adminServers){
   h+='<span class="xctl"><span class="stlabel" style="color:'+col+'">'+lb+'</span>';
   h+='<button class="xsw '+(n.xray_running?"on":"")+'" role="switch" aria-checked="'+(n.xray_running?"true":"false")+'" aria-label="'+esc(n.name)+' Xray '+(n.xray_running?"停止":"启动")+'" '+(n.status!=="online"?"disabled":"")+' onclick="__xrayToggle('+Number(n.id)+','+(n.xray_running?"true":"false")+',this)"></button></span>';
  }else h+='<span class="stlabel" style="color:'+col+'">'+lb+'</span>';
  h+='</div>';});
 h+='</div>';
 return h;
}
function __xrayToggle(id,running,btn){
 var action=running?"stop":"start",verb=running?"停止":"启动";
 if(!id||btn.disabled||!window.confirm("确定要"+verb+"这台服务器的 Xray 吗？"))return;
 btn.disabled=true;btn.style.opacity=".45";hap("impact","medium");
 fetch("/api/tg-webapp/admin/xray-control",{method:"POST",headers:{"Content-Type":"application/json","X-Telegram-Init-Data":window.__init},body:JSON.stringify({server_id:id,action:action})})
  .then(function(r){return r.json().then(function(j){return{ok:r.ok,j:j};});})
  .then(function(res){
   if(!res.ok){throw new Error(res.j.error||verb+"失败");}
   hap("notif","success");
   btn.classList.toggle("on",!running);btn.setAttribute("aria-checked",!running?"true":"false");
   setTimeout(load,1500);
  })
  .catch(function(err){btn.disabled=false;btn.style.opacity="";hap("notif","error");window.alert(err.message||verb+"失败");});
}
window.__xrayToggle=__xrayToggle;
function render(d){
 document.getElementById("app").classList.remove("hide");
 document.getElementById("view-home").innerHTML=renderHome(d);
 document.getElementById("view-traffic").innerHTML=renderTraffic(d);
 document.getElementById("view-status").innerHTML=renderStatus(d);
 if(d.bound!==false||d.is_admin)document.getElementById("nav").classList.remove("hide");
 if(d.is_admin){document.getElementById("nav-invites").classList.remove("hide");document.getElementById("nav-users").classList.remove("hide");}
}

// ===== 管理员:邀请码 =====
function invStatus(ic){if(ic.revoked)return["✗ 已撤销","var(--warn)"];if(!ic.usable)return["○ 已用尽/过期","var(--unknown)"];return["✓ 可用","var(--ok)"];}
function renderInvites(){
 var inv=window.__inv||{},pkgs=inv.packages||[],list=inv.invites||[];
 var h='<div class="card"><div class="title">发布公告</div>';
 h+='<input id="an-title" maxlength="100" class="inp" placeholder="标题(可空,默认「公告」)">';
 h+='<textarea id="an-body" class="inp" rows="3" placeholder="公告内容 — 发给有生效套餐的 TG 用户" maxlength="1800"></textarea>';
 h+='<div id="an-msg" class="warn" style="font-size:13px;min-height:18px;margin:4px 0"></div>';
 h+='<button class="btn" style="width:100%;padding:11px" onclick="__postAnnounce(this)">发布公告</button>';
 h+='</div>';
 h+='<div class="card"><div class="title">当前生效公告</div><div id="announce-list"><div class="muted">加载中…</div></div></div>';
 h+='<div class="card"><div class="title">生成兑换码</div>';
 h+='<select id="i-purpose" class="inp" aria-label="用途" onchange="__invitePurpose()"><option value="register">注册账号</option><option value="bind">绑定 Telegram</option><option value="renew">套餐续期</option></select>';
 h+='<input id="i-target" class="inp" placeholder="指定账号" style="display:none">';
 h+='<div id="i-package-fields"><div class="muted" style="margin-bottom:4px">套餐</div>';
 h+='<select id="i-pkg" class="inp" style="margin-top:0">';
 h+='<option value="0">不绑套餐</option>';
 pkgs.forEach(function(p){h+='<option value="'+p.id+'">'+esc(p.name)+' ('+(p.cycle_days)+'天)</option>';});
 h+='</select>';
 h+='<div class="muted" style="margin:10px 0 4px">有效期</div><div class="seg" id="i-dur">';
 [0,1,3,6,12].forEach(function(m,i){h+='<button class="'+(i==0?"active":"")+'" onclick="__durpick(this,'+m+')">'+(m===0?"套餐周期":m==12?"1年":m+"月")+'</button>';});
 h+='</div><label id="i-switch-row" class="muted" style="display:none;margin:10px 0"><input type="checkbox" id="i-switch"> 允许更换套餐</label></div>';
 h+='<div class="muted" style="margin:10px 0 4px">使用次数(>1 可多用户共用一个码)</div>';
 h+='<input id="i-max" class="inp" type="number" min="1" value="1" placeholder="使用次数">';
 h+='<div id="i-msg" class="warn" style="font-size:13px;min-height:18px;margin:4px 0"></div>';
 h+='<button class="btn" style="width:100%;padding:11px" onclick="__createInv(this)">生成兑换码</button>';
 h+='</div>';
 // list
 h+='<div class="card"><div class="title">兑换码('+list.length+')</div>';
 if(!list.length)h+='<div class="muted">暂无兑换码。</div>';
 list.forEach(function(ic){var st=invStatus(ic);
  h+='<div class="st"><div style="flex:1"><div style="font-family:monospace">'+esc(ic.code)+'</div>';
  h+='<div class="muted" style="font-size:12px">'+esc(st[0])+' · '+esc(({register:'注册',bind:'绑定',renew:'续期'})[ic.purpose]||'旧版')+' · '+ic.used_count+'/'+ic.max_uses+'</div></div>';
	 h+='<button class="btn" onclick="__copyInv('+jsa(ic.code)+')">复制文案</button>';
	 if(!ic.revoked)h+='<button class="btn" style="background:var(--warn)" onclick="__revokeInv('+jsa(ic.code)+',this)">撤销</button>';
	 else h+='<button class="btn" style="background:var(--unknown)" onclick="__deleteInv('+jsa(ic.code)+',this)">删除</button>';
  h+='</div>';});
 h+='</div>';
 document.getElementById("view-invites").innerHTML=h;
 window.__dur=0;
 loadAnnouncements();
}
// 加载当前生效公告 → 渲染到 #announce-list(带删除按钮)
function loadAnnouncements(){
 var box=document.getElementById("announce-list"); if(!box)return;
 fetch("/api/tg-webapp/admin/announcements",{headers:{"X-Telegram-Init-Data":window.__init}})
  .then(function(r){return r.json();})
  .then(function(j){
   var arr=(j&&j.announcements)||[];
   if(!arr.length){box.innerHTML='<div class="muted">暂无生效公告。</div>';return;}
   var h="";
   arr.forEach(function(a){
    h+='<div class="st"><div style="flex:1;min-width:0">';
    h+='<div style="font-weight:600">'+esc(a.title||"公告")+' <span class="muted" style="font-size:11px">'+esc(a.type||"")+'</span></div>';
    h+='<div class="muted" style="font-size:12px;white-space:pre-wrap;word-break:break-all">'+esc(a.body||"")+'</div></div>';
    h+='<button class="btn" style="background:var(--warn)" onclick="__delAnnounce('+a.id+',this)">从 Mini App 删除</button></div>';
   });
   box.innerHTML=h;
  })
  .catch(function(){box.innerHTML='<div class="muted">加载失败。</div>';});
}
function __delAnnounce(id,btn){
 if(!window.confirm("从 Mini App 删除这条公告？"))return;
 btn.disabled=true;btn.textContent="…";
 fetch("/api/tg-webapp/admin/announce-delete",{method:"POST",headers:{"Content-Type":"application/json","X-Telegram-Init-Data":window.__init},body:JSON.stringify({id:id})})
  .then(function(r){return r.json().then(function(j){return{ok:r.ok,j:j};});})
  .then(function(res){if(!res.ok){btn.disabled=false;btn.textContent="从 Mini App 删除";toast(res.j.error||"删除失败");return;}hap("notif","success");loadAnnouncements();})
  .catch(function(){btn.disabled=false;btn.textContent="从 Mini App 删除";toast("网络错误");});
}
window.__delAnnounce=__delAnnounce;
function __durpick(btn,m){window.__dur=m;document.querySelectorAll("#i-dur button").forEach(function(b){b.classList.remove("active");});btn.classList.add("active");}
window.__durpick=__durpick;
// __copyInv:复制主控配置的注册文案(替换 {兑换码}/{主控域名}/{机器人地址});模板为空则只复制码。
// 用 split/join 兼容老 webview(无 replaceAll)。
function __copyInv(code){
 var inv=window.__inv||{}, item=(inv.invites||[]).find(function(row){return row.code===code;});
 var tpl=item&&item.purpose==="register"?(inv.redeem_template||"").trim():"";
 var link=inv.bot_url?inv.bot_url+"?start="+encodeURIComponent(code):"";
 var text=tpl?tpl.split("{兑换码}").join(code).split("{主控域名}").join(inv.master_url||"").split("{机器人地址}").join(link):link||"/start "+code;
 hap("impact","light");copyText(text);toast("分享文案已复制");
}
window.__copyInv=__copyInv;
function __postAnnounce(btn){
 var msg=document.getElementById("an-msg");msg.textContent="";
 var title=document.getElementById("an-title").value.trim();
 var body=document.getElementById("an-body").value.trim();
 if(!body){msg.textContent="请输入公告内容";return;}
 btn.disabled=true;btn.textContent="发布中...";
 fetch("/api/tg-webapp/admin/announce",{method:"POST",headers:{"Content-Type":"application/json","X-Telegram-Init-Data":window.__init},body:JSON.stringify({title:title,body:body})})
  .then(function(r){return r.json().then(function(j){return{ok:r.ok,j:j};});})
  .then(function(res){btn.disabled=false;btn.textContent="发布公告";
   if(!res.ok){msg.textContent=res.j.error||"发布失败";return;}
   hap("notif","success");document.getElementById("an-title").value="";document.getElementById("an-body").value="";toast("公告已发布");loadAnnouncements();})
  .catch(function(){btn.disabled=false;btn.textContent="发布公告";msg.textContent="网络错误";});
}
window.__postAnnounce=__postAnnounce;
function loadInvites(){
 document.getElementById("view-invites").innerHTML='<div class="card"><div class="muted">加载中...</div></div>';
 fetch("/api/tg-webapp/admin/invites",{headers:{"X-Telegram-Init-Data":window.__init}})
  .then(function(r){if(!r.ok)throw new Error(r.status);return r.json();})
  .then(function(j){window.__inv=j;window.__invLoaded=true;renderInvites();})
  .catch(function(){document.getElementById("view-invites").innerHTML='<div class="card">加载失败。</div>';});
}
function __invitePurpose(){
 var purpose=document.getElementById("i-purpose").value;
 var target=document.getElementById("i-target");
 target.style.display=purpose==="register"?"none":"";
 target.placeholder=purpose==="bind"?"指定账号（必填）":"指定账号（可选）";
 document.getElementById("i-package-fields").style.display=purpose==="bind"?"none":"";
 document.getElementById("i-switch-row").style.display=purpose==="renew"?"block":"none";
}
window.__invitePurpose=__invitePurpose;
function __createInv(btn){
 var msg=document.getElementById("i-msg");msg.textContent="";
 var pkg=parseInt(document.getElementById("i-pkg").value,10)||0;
 var mu=parseInt(document.getElementById("i-max").value,10)||1;if(mu<1)mu=1;
 var purpose=document.getElementById("i-purpose").value;
 var target=purpose==="register"?"":document.getElementById("i-target").value.trim();
 if(purpose==="bind"&&!target){msg.textContent="请输入要绑定的用户名";return;}
 if(purpose==="renew"&&!pkg){msg.textContent="请选择续期套餐";return;}
 var body={purpose:purpose,bind_username:target,package_id:purpose!=="bind"&&pkg?pkg:null,duration_months:window.__dur||0,max_uses:target?1:mu,allow_package_change:purpose==="renew"&&document.getElementById("i-switch").checked};
 btn.disabled=true;btn.textContent="生成中...";
 fetch("/api/tg-webapp/admin/invite-create",{method:"POST",headers:{"Content-Type":"application/json","X-Telegram-Init-Data":window.__init},body:JSON.stringify(body)})
  .then(function(r){return r.json().then(function(j){return{ok:r.ok,j:j};});})
  .then(function(res){btn.disabled=false;btn.textContent="生成兑换码";
   if(!res.ok){msg.textContent=res.j.error||"生成失败";return;}
   hap("notif","success");
   toast("已生成兑换码:"+res.j.code);
   loadInvites();})
  .catch(function(){btn.disabled=false;btn.textContent="生成兑换码";msg.textContent="网络错误";});
}
window.__createInv=__createInv;
function __revokeInv(code,btn){
 btn.disabled=true;btn.textContent="...";
 fetch("/api/tg-webapp/admin/invite-revoke",{method:"POST",headers:{"Content-Type":"application/json","X-Telegram-Init-Data":window.__init},body:JSON.stringify({code:code})})
  .then(function(r){return r.json().then(function(j){return{ok:r.ok,j:j};});})
  .then(function(res){if(res.ok){hap("impact","medium");loadInvites();}else{btn.disabled=false;btn.textContent="撤销";toast(res.j.error||"撤销失败");}})
  .catch(function(){btn.disabled=false;btn.textContent="撤销";});
}
window.__revokeInv=__revokeInv;
function __deleteInv(code,btn){
 btn.disabled=true;btn.textContent="...";
 fetch("/api/tg-webapp/admin/invite-delete",{method:"POST",headers:{"Content-Type":"application/json","X-Telegram-Init-Data":window.__init},body:JSON.stringify({code:code})})
  .then(function(r){return r.json().then(function(j){return{ok:r.ok,j:j};});})
  .then(function(res){if(res.ok){hap("impact","medium");toast("已删除");loadInvites();}else{btn.disabled=false;btn.textContent="删除";toast(res.j.error||"删除失败");}})
  .catch(function(){btn.disabled=false;btn.textContent="删除";});
}
window.__deleteInv=__deleteInv;
// ===== 管理员:用户管理(搜索 / 续期 / 改套餐)=====
function uDays(end){if(!end)return null;return Math.ceil((new Date(end+"T23:59:59").getTime()-Date.now())/86400000);}
function uBadge(end,hasPkg){if(!hasPkg)return '<span class="muted">未绑套餐</span>';var d=uDays(end);if(d===null)return '<span class="muted">无到期</span>';var col=d<0?"var(--unknown)":(d<7?"var(--warn)":"var(--ok)");return '<span style="color:'+col+'">'+(d<0?"已过期":("剩 "+d+" 天"))+'</span>';}
function renderUsers(){
 var h='<div class="card"><div class="title">用户管理</div>';
 h+='<input id="u-q" class="inp" style="margin-top:0" oninput="__filterUsers()" placeholder="搜索用户名 / 昵称 / 套餐">';
 h+='<div id="u-list" style="margin-top:8px"></div></div>';
 document.getElementById("view-users").innerHTML=h;
 renderUserList();
}
function renderUserList(){
 var data=window.__users||{},all=data.users||[],pkgs=data.packages||[];
 var qEl=document.getElementById("u-q"),q=(qEl?qEl.value:"").trim().toLowerCase();
 var list=all.filter(function(u){return u.role!=="admin";}).filter(function(u){
  if(!q)return true;
  return (u.username||"").toLowerCase().indexOf(q)>=0||(u.nickname||"").toLowerCase().indexOf(q)>=0||(u.package_name||"").toLowerCase().indexOf(q)>=0;});
 var h='';
 if(!list.length){document.getElementById("u-list").innerHTML='<div class="muted" style="padding:6px 0">无匹配用户。</div>';return;}
 list.forEach(function(u,i){var hasPkg=!!u.package_id;
  h+='<div class="st" style="flex-direction:column;align-items:stretch;gap:6px">';
  h+='<div style="display:flex;justify-content:space-between;gap:8px"><div style="min-width:0"><div style="font-weight:600">'+esc(u.username)+(u.nickname?' <span class="muted" style="font-weight:400">'+esc(u.nickname)+'</span>':'')+'</div><div class="muted" style="font-size:12px">'+esc(u.package_name||"未绑套餐")+(hasPkg?' · 本周期已用 '+hb(u.traffic_used||0):'')+'</div></div>';
  h+='<div style="text-align:right;font-size:12px;white-space:nowrap">'+uBadge(u.package_end_date,hasPkg)+(u.package_end_date?'<div class="muted">'+esc(u.package_end_date)+'</div>':'')+'</div></div>';
	 if(hasPkg){h+='<div class="seg" style="margin-top:2px">';[30,60,90].forEach(function(dd){h+='<button onclick="__extendUser('+jsa(u.username)+','+dd+',this)">+'+dd+'天</button>';});h+='</div>';}
  h+='<div style="display:flex;gap:6px"><select id="pk-'+i+'" class="inp" style="margin-top:0;flex:1">';
  pkgs.forEach(function(p){var sel=(u.package_id&&u.package_id==p.id)?" selected":"";h+='<option value="'+p.id+'"'+sel+'>'+esc(p.name)+'</option>';});
	 h+='</select><button class="btn" onclick="__assignPkg('+jsa(u.username)+','+i+',this)">'+(hasPkg?"改套餐":"绑定")+'</button></div>';
  h+='</div>';});
 document.getElementById("u-list").innerHTML=h;
}
function __filterUsers(){renderUserList();}
window.__filterUsers=__filterUsers;
function loadUsers(){
 document.getElementById("view-users").innerHTML='<div class="card"><div class="muted">加载中...</div></div>';
 fetch("/api/tg-webapp/admin/users",{headers:{"X-Telegram-Init-Data":window.__init}})
  .then(function(r){if(!r.ok)throw new Error(r.status);return r.json();})
  .then(function(j){window.__users=j;window.__usersLoaded=true;renderUsers();})
  .catch(function(){document.getElementById("view-users").innerHTML='<div class="card">加载失败。</div>';});
}
function __extendUser(username,days,btn){
 btn.disabled=true;var old=btn.textContent;btn.textContent="...";
 fetch("/api/tg-webapp/admin/user-extend",{method:"POST",headers:{"Content-Type":"application/json","X-Telegram-Init-Data":window.__init},body:JSON.stringify({username:username,days:days})})
  .then(function(r){return r.json().then(function(j){return{ok:r.ok,j:j};});})
  .then(function(res){btn.disabled=false;btn.textContent=old;
   if(!res.ok){toast(res.j.error||"续期失败");return;}
   hap("notif","success");toast("已为 "+username+" 续期 "+days+" 天");loadUsers();})
  .catch(function(){btn.disabled=false;btn.textContent=old;toast("网络错误");});
}
window.__extendUser=__extendUser;
function __assignPkg(username,i,btn){
 var sel=document.getElementById("pk-"+i);var pid=parseInt(sel?sel.value:"0",10)||0;
 if(pid<=0){toast("请选择套餐");return;}
 btn.disabled=true;var old=btn.textContent;btn.textContent="...";
 fetch("/api/tg-webapp/admin/user-assign",{method:"POST",headers:{"Content-Type":"application/json","X-Telegram-Init-Data":window.__init},body:JSON.stringify({username:username,package_id:pid})})
  .then(function(r){return r.json().then(function(j){return{ok:r.ok,j:j};});})
  .then(function(res){btn.disabled=false;btn.textContent=old;
   if(!res.ok){toast(res.j.error||"修改失败");return;}
   hap("notif","success");toast("已修改 "+username+" 的套餐");loadUsers();})
  .catch(function(){btn.disabled=false;btn.textContent=old;toast("网络错误");});
}
window.__assignPkg=__assignPkg;
function load(){
 fetch("/api/tg-webapp/me",{headers:{"X-Telegram-Init-Data":window.__init}})
  .then(function(r){if(!r.ok)throw new Error(r.status);return r.json();})
  .then(render)
  .catch(function(){document.getElementById("app").classList.remove("hide");document.getElementById("view-home").innerHTML='<div class="card">加载失败,请稍后重试。</div>';});
}
(function(){
 setScheme();
 if(tg&&tg.onEvent)tg.onEvent("themeChanged",setScheme);
 var initData=(tg&&tg.initData)?tg.initData:"";
 // 本地浏览器预览(webapp_dev_preview=true):使用固定哨兵值,后端仅对 loopback
 // 请求放行并映射到第一个 admin_tg_id。签名 initData 永不进入 URL 或访问日志。
 if(!initData&&__DEVPREVIEW__){initData="__devpreview__";}
 if(!initData){document.getElementById("notice").classList.remove("hide");return;}
 window.__init=initData;
 if(tg){tg.ready();tg.expand();}
 load();
})();
</script>
</body>
</html>`
