"""Inline stylesheet and script of the HTML report (no external resource, no library).

The script only enhances a page that is complete without it: it reads the markup and the JSON
data block, and builds every node with createElement and textContent (never innerHTML)."""

CSS = r"""
:root{--pine:#0c322c;--surface:#ffffff;--ink:#0c322c;--muted:#4f5f5c;--line:#dcdcdc;--zebra:#f6f7f6;--fog:#efefef;--link:#2453ff;--accent:#30ba78;--mint:#90ebcd;--head:#0c322c;--head-ink:#ffffff;--th:#0c322c;--th-ink:#ffffff;--tile:#0c322c;--tile-ink:#ffffff;--tile-num:#30ba78;--crit:#c62d2d;--warn:#f08a24;--info:#2453ff;--ok:#30ba78;--on-crit:#ffffff;--on-warn:#0c322c;--on-info:#ffffff;--on-ok:#0c322c;--na:#efefef;--ok-bg:#dcf5e8;--warn-bg:#fff4ee;--peach:#ffd8c2;--hover:#eef8f3;--open:#e3f5ec;--more:#fbfcfb;--field:#7d8c89;--shade:rgba(12,50,44,.4);--shadow:rgba(0,0,0,.25);--bar-shadow:rgba(12,50,44,.06);--track:#e3e8e6;--neutral:#5d6d69;--h1:#66c093;--h2:#4ca77b;--h3:#25855b;--h4:#007047;--h5:#005932;--h6:#00421e;--hk1:#0c322c;--hk2:#0c322c;--hk3:#ffffff;--hk4:#ffffff;--hk5:#ffffff;--hk6:#ffffff;--k1:#257de0;--k2:#00a888;--k3:#6a4ce2;--tip:#0c322c;--tip-ink:#ffffff}
:root[data-theme=dark]{--pine:#0c322c;--surface:#0f1d1a;--ink:#e8efed;--muted:#9fb1ac;--line:#24403a;--zebra:#132521;--fog:#1a2f2a;--link:#8fa6ff;--accent:#3db07c;--mint:#90ebcd;--head:#0a1715;--head-ink:#e8efed;--th:#17302a;--th-ink:#e8efed;--tile:#17302a;--tile-ink:#e8efed;--tile-num:#3db07c;--crit:#b33736;--warn:#c17924;--info:#4963b3;--ok:#3db07c;--on-crit:#ffffff;--on-warn:#0f1d1a;--on-info:#ffffff;--on-ok:#0f1d1a;--na:#24403a;--ok-bg:#163a2b;--warn-bg:#3a2a17;--peach:#5a3a1f;--hover:#173029;--open:#1b3a31;--more:#122420;--field:#5d7570;--shade:rgba(0,0,0,.55);--shadow:rgba(0,0,0,.6);--bar-shadow:rgba(0,0,0,.3);--track:#24403a;--neutral:#9fb1ac;--h1:#005e37;--h2:#0b764d;--h3:#45a075;--h4:#60ba8d;--h5:#7ad4a5;--h6:#94eebf;--hk1:#e8efed;--hk2:#e8efed;--hk3:#0f1d1a;--hk4:#0f1d1a;--hk5:#0f1d1a;--hk6:#0f1d1a;--k1:#338ced;--k2:#00a888;--k3:#9887ef;--tip:#e8efed;--tip-ink:#0f1d1a}
@media screen and (prefers-color-scheme:dark){:root:not([data-theme=light]){--pine:#0c322c;--surface:#0f1d1a;--ink:#e8efed;--muted:#9fb1ac;--line:#24403a;--zebra:#132521;--fog:#1a2f2a;--link:#8fa6ff;--accent:#3db07c;--mint:#90ebcd;--head:#0a1715;--head-ink:#e8efed;--th:#17302a;--th-ink:#e8efed;--tile:#17302a;--tile-ink:#e8efed;--tile-num:#3db07c;--crit:#b33736;--warn:#c17924;--info:#4963b3;--ok:#3db07c;--on-crit:#ffffff;--on-warn:#0f1d1a;--on-info:#ffffff;--on-ok:#0f1d1a;--na:#24403a;--ok-bg:#163a2b;--warn-bg:#3a2a17;--peach:#5a3a1f;--hover:#173029;--open:#1b3a31;--more:#122420;--field:#5d7570;--shade:rgba(0,0,0,.55);--shadow:rgba(0,0,0,.6);--bar-shadow:rgba(0,0,0,.3);--track:#24403a;--neutral:#9fb1ac;--h1:#005e37;--h2:#0b764d;--h3:#45a075;--h4:#60ba8d;--h5:#7ad4a5;--h6:#94eebf;--hk1:#e8efed;--hk2:#e8efed;--hk3:#0f1d1a;--hk4:#0f1d1a;--hk5:#0f1d1a;--hk6:#0f1d1a;--k1:#338ced;--k2:#00a888;--k3:#9887ef;--tip:#e8efed;--tip-ink:#0f1d1a}}
@media print{:root,:root[data-theme]{--pine:#0c322c;--surface:#ffffff;--ink:#0c322c;--muted:#4f5f5c;--line:#dcdcdc;--zebra:#f6f7f6;--fog:#efefef;--link:#2453ff;--accent:#30ba78;--mint:#90ebcd;--head:#0c322c;--head-ink:#ffffff;--th:#0c322c;--th-ink:#ffffff;--tile:#0c322c;--tile-ink:#ffffff;--tile-num:#30ba78;--crit:#c62d2d;--warn:#f08a24;--info:#2453ff;--ok:#30ba78;--on-crit:#ffffff;--on-warn:#0c322c;--on-info:#ffffff;--on-ok:#0c322c;--na:#efefef;--ok-bg:#dcf5e8;--warn-bg:#fff4ee;--peach:#ffd8c2;--hover:#eef8f3;--open:#e3f5ec;--more:#fbfcfb;--field:#7d8c89;--shade:rgba(12,50,44,.4);--shadow:rgba(0,0,0,.25);--bar-shadow:rgba(12,50,44,.06);--track:#e3e8e6;--neutral:#5d6d69;--h1:#66c093;--h2:#4ca77b;--h3:#25855b;--h4:#007047;--h5:#005932;--h6:#00421e;--hk1:#0c322c;--hk2:#0c322c;--hk3:#ffffff;--hk4:#ffffff;--hk5:#ffffff;--hk6:#ffffff;--k1:#257de0;--k2:#00a888;--k3:#6a4ce2;--tip:#0c322c;--tip-ink:#ffffff}}
*{box-sizing:border-box}
body{font-family:"SUSE",Poppins,system-ui,sans-serif;margin:0;color:var(--ink);background:var(--surface);line-height:1.45}
header{background:var(--head);color:var(--head-ink);padding:1.2rem 2rem 1rem;border-bottom:6px solid var(--accent);
display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:.6rem 2rem}
header h1{margin:0 0 .25rem;font-weight:600;font-size:1.5rem} header .meta{color:var(--mint);font-size:.9rem}
button.theme{font:inherit;font-size:.85rem;background:transparent;color:var(--head-ink);border:1px solid var(--mint);
border-radius:4px;padding:.3rem .8rem;cursor:pointer} button.theme[aria-pressed=true]{background:var(--mint);color:var(--pine)}
nav.toc{display:flex;flex-wrap:wrap;gap:.4rem 1.2rem;padding:.6rem 2rem;border-bottom:1px solid var(--line)}
main{padding:.4rem 2rem 2rem}
h2{border-left:6px solid var(--accent);padding-left:.6rem;margin:1.8rem 0 .8rem;font-size:1.3rem}
.js .panel>h2:first-child{margin-top:1.1rem}
h3{font-size:1.02rem;margin:1.4rem 0 .5rem} h3.cname{font-size:1.15rem;border-bottom:2px solid var(--fog);padding-bottom:.2rem}
h4{font-size:.95rem;margin:1rem 0 .4rem}
p.meta,p.note,.count{color:var(--muted);font-size:.88rem}
a{color:var(--link)} code{background:var(--fog);padding:0 .25rem;border-radius:3px;font-size:.92em}
pre{background:var(--fog);padding:.6rem .8rem;overflow:auto;font-size:.8rem;border-radius:4px;white-space:pre-wrap}
.kpis{display:flex;gap:.8rem;margin:1rem 0;flex-wrap:wrap}
.kpi{background:var(--tile);color:var(--tile-ink);padding:.7rem 1.1rem;border-radius:6px;min-width:8rem;font-size:.9rem}
.kpi b{display:block;font-size:1.8rem;line-height:1.2;color:var(--tile-num)}
.kpi i{display:inline-block;width:.7rem;height:.7rem;border-radius:2px;margin-right:.4rem;vertical-align:0}
.k-critical i{background:var(--crit)} .k-warning i{background:var(--warn)} .k-info i{background:var(--info)}
.k-na i{background:var(--neutral)} .k-critical b,.k-warning b,.k-info b,.k-na b{color:var(--tile-ink)}
.badge{display:table;padding:.3rem .8rem;border-radius:4px;font-size:.9rem;margin:.2rem 0}
.badge.ok{background:var(--ok-bg)} .badge.partial{background:var(--warn-bg);border-left:4px solid var(--warn)}
.badge.go{background:var(--ok-bg);border-left:4px solid var(--ok)} .badge.nogo{background:var(--crit);color:var(--on-crit);font-weight:600}
.badge.check{background:var(--warn-bg);border-left:4px solid var(--warn)} .badge.undecided{background:var(--na);border-left:4px solid var(--neutral)}
.ust{display:inline-block;padding:0 .4rem;border-radius:3px;white-space:nowrap} .ust.blocker{background:var(--crit);color:var(--on-crit)}
.ust.check{background:var(--warn);color:var(--on-warn)} .ust.ok{background:var(--ok-bg)} .ust.na,.ust.partial{background:var(--na)}
.ust.na{font-size:inherit;font-weight:inherit}
#problems td.long,table.targets td.long{max-width:16rem;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
ol.top{padding-left:1.4rem} ol.top li{margin:.3rem 0} ol.top .n{color:var(--muted);font-size:.88rem}
.scroll{overflow:auto;margin:.4rem 0 1.2rem;border:1px solid var(--line);border-radius:4px}
#p-vms .scroll,#p-hosts .scroll,#p-drivers details .scroll{max-height:calc(100vh - 12rem)}
.scroll.fit{display:inline-block;max-width:100%;vertical-align:top} .scroll.fit+h3{margin-top:.6rem}
#vms td,#hosts td{white-space:nowrap} #vms td.long,#hosts td.long{max-width:18rem;overflow:hidden;text-overflow:ellipsis}
#hosts td.long{max-width:11rem}
.vmpanel .src{color:var(--muted);font-size:.78rem;display:block}
table{border-collapse:separate;border-spacing:0;width:100%;font-size:.84rem}
.scroll>table{margin:0} table.compact{width:auto;min-width:24rem}
th,td{border-bottom:1px solid var(--line);padding:.38rem .55rem;text-align:left;vertical-align:top}
th{background:var(--th);color:var(--th-ink);position:sticky;top:0;z-index:1;font-weight:600;white-space:nowrap}
tbody tr:nth-child(even) td{background:var(--zebra)}
th.r,td.r{text-align:right;font-variant-numeric:tabular-nums}
.critical,.warning,.info,.na{padding:0 .4rem;border-radius:3px;font-weight:600;font-size:.82em;white-space:nowrap}
.critical{color:var(--on-crit);background:var(--crit)}
.warning{color:var(--on-warn);background:var(--warn)}
.info{color:var(--on-info);background:var(--info)}
.na{color:var(--ink);background:var(--na)}
.ver{padding:0 .4rem;border-radius:3px;font-family:monospace}
.ver.latest{background:var(--ok);color:var(--on-ok)} .ver.older{background:var(--peach)}
.sig{color:var(--muted);font-size:.88rem} .legend{color:var(--muted);font-size:.88rem;max-width:62rem}
details{margin:.4rem 0;border:1px solid var(--line);border-left:4px solid var(--accent);border-radius:4px;padding:.4rem .8rem}
summary{cursor:pointer;font-weight:500}
.rules tbody td{background:var(--surface)} .rules tr.main:hover td{background:var(--hover)}
.rules tr.more td{background:var(--more)} .rules tr.more details{border:0;padding:0;margin:0}
.js .rules tr.main{cursor:pointer} .js .rules tr.more{display:none} .js .rules tbody.open tr.more{display:table-row}
.js .rules tr.more summary{display:none} .js .rules tbody.open tr.main td{background:var(--open)}
.js .rules tr.more>td{padding:.4rem 1rem 1rem 2.6rem}
table.targets{width:auto;min-width:30rem;margin:.4rem 0} table.targets th{position:static}
.hint{border-left:4px solid var(--warn);background:var(--warn-bg);padding:.4rem 1rem;border-radius:4px;margin:.8rem 0}
.hint.banner{margin:.8rem 2rem}
.st{padding:0 .45rem;border-radius:3px;font-size:.82em;font-weight:600}
.st.read{background:var(--ok-bg)} .st.forbidden{background:var(--crit);color:var(--on-crit)} .st.error{background:var(--peach)}
.st.absent,.st.not-recorded{background:var(--fog)}
.tabbar{position:sticky;top:0;z-index:5;background:var(--surface);display:flex;align-items:center;gap:1rem;padding:0 2rem;
border-bottom:1px solid var(--line);box-shadow:0 2px 6px var(--bar-shadow)}
[role=tablist]{display:flex;flex-wrap:wrap;flex:1}
[role=tab]{font:inherit;background:none;border:0;border-bottom:3px solid transparent;padding:.75rem .9rem .6rem;
color:var(--muted);cursor:pointer;font-weight:500}
[role=tab]:hover{color:var(--ink);background:var(--fog)}
[role=tab][aria-selected=true]{color:var(--ink);border-bottom-color:var(--accent);font-weight:600}
.cnt{display:inline-block;margin-left:.35rem;padding:0 .45rem;border-radius:9px;background:var(--fog);font-size:.78rem}
.cnt.warn{background:var(--peach)}
.tabbar label{font-size:.88rem;color:var(--muted);white-space:nowrap}
select,input{font:inherit;font-size:.88rem;padding:.3rem .5rem;border:1px solid var(--field);border-radius:4px;background:var(--surface);color:var(--ink)}
input[type=search]{width:18rem} .controls select{max-width:16rem}
.controls{display:flex;flex-wrap:wrap;gap:.5rem;align-items:center;margin:.5rem 0}
.chip{font:inherit;font-size:.82rem;border:1px solid var(--ink);background:var(--surface);color:var(--ink);border-radius:999px;
padding:.15rem .75rem;cursor:pointer}
.chip[aria-pressed=true]{background:var(--ink);color:var(--surface)}
th button.sort{all:unset;cursor:pointer;display:inline-flex;align-items:center;gap:.3rem}
th button.sort::after{content:"\2195";opacity:.45;font-size:.8em}
th[aria-sort=ascending] button.sort::after{content:"\25B2";opacity:1}
th[aria-sort=descending] button.sort::after{content:"\25BC";opacity:1}
button.exp{all:unset;cursor:pointer;display:inline-block;width:1rem;margin-right:.3rem;color:var(--muted)}
button.exp::before{content:"\25B8"} button.exp[aria-expanded=true]::before{content:"\25BE"}
a.kpi{text-decoration:none} a.kpi:hover{outline:3px solid var(--accent)} #problems td.det{min-width:20rem}
#problems .fix{color:var(--muted);font-size:.88rem;margin:.3rem 0 0}
button.vm,button.link{all:unset;cursor:pointer;color:var(--link);text-decoration:underline;text-underline-offset:2px}
:focus-visible{outline:3px solid var(--link);outline-offset:2px}
.hide{display:none!important}
.backdrop{position:fixed;inset:0;background:var(--shade);z-index:20}
.vmpanel{position:fixed;top:0;right:0;bottom:0;width:min(600px,94vw);background:var(--surface);z-index:21;overflow:auto;
padding:1rem 1.4rem 2rem;box-shadow:-8px 0 28px var(--shadow);border-left:6px solid var(--accent)}
.vmpanel .top{display:flex;justify-content:space-between;align-items:flex-start;gap:1rem}
.vmpanel h2{border:0;padding:0;margin:.2rem 0;word-break:break-all}
.vmpanel h3{border-bottom:1px solid var(--line);padding-bottom:.2rem}
.vmpanel .close{font:inherit;background:var(--th);color:var(--th-ink);border:0;border-radius:4px;padding:.35rem .8rem;cursor:pointer}
dl.hw{display:grid;grid-template-columns:10rem 1fr;gap:.2rem .8rem;font-size:.9rem;margin:0}
dl.hw dt{color:var(--muted)} dl.hw dd{margin:0;word-break:break-word;white-space:pre-line}
.vmpanel ul{padding-left:1.2rem;margin:.3rem 0} .vmpanel li{margin:.35rem 0}
.vmpanel .det{font-size:.92rem} .vmpanel .fix{color:var(--muted);font-size:.88rem;margin:.15rem 0 0}
@media (max-width:800px){main,header,.tabbar,nav.toc{padding-left:1rem;padding-right:1rem} input[type=search]{width:100%}}
@media print{
.tabbar,nav.toc,.controls,.vmpanel,.backdrop,button.exp,button.more-rules,button.theme,.hr-tip{display:none!important}
.panel[hidden]{display:block!important} .hide:not(.backdrop):not(.vmpanel):not(.hr-tip){display:revert!important}
.js .rules tr.more{display:table-row!important} .scroll{max-height:none!important;overflow:visible}
th{position:static} header,th,.kpi,.critical,.warning,.info,svg,.seg,.meter,.heat td{-webkit-print-color-adjust:exact;print-color-adjust:exact}
th button.sort::after{content:none}}
/* 0.12.0 views */
.view{margin:1rem 0 1.4rem} .vsum{max-width:64rem;margin:1rem 0}
.legend{display:flex;flex-wrap:wrap;gap:.3rem 1.1rem;font-size:.84rem;color:var(--muted);margin:.3rem 0}
.lg i{display:inline-block;width:.75rem;height:.75rem;border-radius:2px;margin-right:.35rem;vertical-align:-1px}
.lg i.limitkey{width:0;height:.95rem;border-left:2px dashed var(--ink);border-radius:0;vertical-align:-3px}
.lg i.k-storage{border-radius:50%} .lg i.k-kernel{transform:rotate(45deg) scale(.85)}
.lg i.k-migration{width:0;height:0;border-radius:0;background:none!important;border:.42rem solid transparent;
border-bottom:.75rem solid var(--neutral);border-top:0}
.s-critical{background:var(--crit);fill:var(--crit)} .s-warning{background:var(--warn);fill:var(--warn)}
.s-info{background:var(--info);fill:var(--info)} .s-ok{background:var(--ok);fill:var(--ok)}
.segbar{display:flex;gap:2px;height:28px;margin:.3rem 0}
a.sb{display:flex;align-items:center;padding-left:.5rem;font-size:.8rem;font-weight:600;text-decoration:none;
border-radius:4px;min-width:3px;overflow:visible} a.sb span{white-space:nowrap}
a.sb.s-critical{color:var(--on-crit)} a.sb.s-warning{color:var(--on-warn)} a.sb.s-info{color:var(--on-info)}
a.sb:hover,a.sb:focus-visible{box-shadow:inset 0 0 0 2px var(--ink)}
.ranked{display:grid;gap:.1rem;max-width:56rem}
.rb{display:grid;grid-template-columns:minmax(9rem,17rem) 1fr 3rem;align-items:center;gap:.6rem;color:var(--ink);
text-decoration:none;font-size:.84rem;padding:.12rem .25rem;border-radius:3px} a.rb:hover{background:var(--hover)}
.rbar span{display:block;height:12px;background:var(--neutral);border-radius:0 4px 4px 0;min-width:2px}
.rv{font-variant-numeric:tabular-nums}
figure.mapfig{margin:.3rem 0 1rem} figcaption{color:var(--muted);font-size:.84rem;margin:.2rem 0 .3rem}
svg.map,svg.timeline{width:100%;max-width:1100px;height:auto;display:block;overflow:visible}
figure.tlfig{margin:.3rem 0 1rem} figure.mapfig,figure.tlfig{overflow-x:auto} svg.map,svg.timeline{min-width:720px}
.heatwrap{max-height:calc(100vh - 12rem)} .view[id^="hm-"]{scroll-margin-top:4rem} table.meters td[data-host]{white-space:nowrap} svg .band{fill:var(--zebra)} svg .tick{fill:var(--muted);font-size:11px;text-anchor:middle} svg .nr{fill:var(--muted);font-size:10px;font-style:italic}
svg .lbl{fill:var(--ink);font-size:12px} svg .none,svg .axis{fill:var(--muted);font-size:11px}
svg .over{fill:var(--ink);font-size:12px;font-weight:600}
svg .limit{stroke:var(--ink);stroke-width:2;stroke-dasharray:4 3} svg .grid{stroke:var(--line);stroke-width:1}
svg .rowline{stroke:var(--line);stroke-width:1}
[data-mark]{cursor:pointer} svg text[data-mark]:hover{text-decoration:underline}
svg .seg:hover,svg .seg:focus,svg .ev:hover,svg .ev:focus{stroke:var(--ink);stroke-width:2;outline:none}
svg .ev{stroke:var(--surface);stroke-width:1.5} svg .hit{fill:transparent}
.k-storage{background:var(--k1);fill:var(--k1)} .k-link{background:var(--k2);fill:var(--k2)}
.k-kernel{background:var(--k3);fill:var(--k3)} .k-migration{background:var(--neutral);fill:var(--neutral)}
details.twin,details.vmlist{border-left-color:var(--line);max-width:100%}
.vmlist p{margin:.3rem 0;line-height:1.9}
table.meters{width:auto} table.meters td.mcell,table.meters th.r{white-space:nowrap;min-width:12rem;text-align:left}
.meter{position:relative;display:inline-block;width:7.5rem;height:10px;background:var(--track);border-radius:5px;
vertical-align:middle} .meter .fill{position:absolute;left:0;top:0;bottom:0;background:var(--neutral);border-radius:5px}
.meter .fill.over{background:var(--warn)} .meter .thr{position:absolute;top:-3px;width:2px;height:16px;background:var(--ink)}
.mv{margin-left:.5rem;font-variant-numeric:tabular-nums} .unk{color:var(--muted)}
.flag{font-size:.75rem;border:1px solid var(--warn);border-radius:3px;padding:0 .3rem;margin-left:.3rem;white-space:nowrap}
table.heat{width:auto} .heat td{text-align:center;min-width:3.4rem;font-variant-numeric:tabular-nums;font-weight:600;
border:2px solid var(--surface)} .heat th[scope=row]{position:static;background:var(--surface);color:var(--ink);
font-weight:500;border-bottom:1px solid var(--line)}
.heat td.h0{background:var(--surface)} .heat td.h1{background:var(--h1);color:var(--hk1)} .heat td.h2{background:var(--h2);color:var(--hk2)}
.heat td.h3{background:var(--h3);color:var(--hk3)} .heat td.h4{background:var(--h4);color:var(--hk4)}
.heat td.h5{background:var(--h5);color:var(--hk5)} .heat td.h6{background:var(--h6);color:var(--hk6)}
.heat td[data-mark]:hover,.heat td[data-mark]:focus{outline:2px solid var(--ink);outline-offset:-3px}
.pfilter{font-size:.84rem;background:var(--open);border-radius:4px;padding:.15rem .5rem}
.pfilter button{margin-left:.4rem}
.hr-tip{position:fixed;z-index:30;max-width:24rem;background:var(--tip);color:var(--tip-ink);font-size:.8rem;line-height:1.35;
padding:.45rem .65rem;border-radius:4px;pointer-events:none;box-shadow:0 4px 14px var(--shadow)}
.hr-tip b,.hr-tip span{display:block} .hr-tip b{font-weight:600;margin-bottom:.1rem}
"""

# Applied in <head> so a stored choice of the theme switch shows from the first paint.
THEME_BOOT = ("try{var t=localStorage.getItem('hr-theme');if(t==='dark'||t==='light')"
              "document.documentElement.setAttribute('data-theme',t);}catch(e){}")

JS = r"""
(function(){'use strict';
var d=document,root=d.documentElement;root.classList.add('js');
var DATA=JSON.parse(d.getElementById('hr-data').textContent),MULTI=DATA.clusters.length>1;
var SEV={critical:0,warning:1,info:2,na:3},TEXT=new Intl.Collator(undefined,{sensitivity:'base',numeric:true});
var MULT={k:1e3,K:1e3,M:1e6,G:1e9,T:1e12,Ki:1024,Mi:1048576,Gi:1073741824,Ti:1099511627776};
var FILTERS={'problems':['Filter findings','findings'],'vms':['Filter VMs','VMs'],'hosts':['Filter hosts','hosts'],'drivers':['Filter drivers','entries'],'guestnics':['Filter adapters','adapters'],'rules':['Filter rules','rules']};
var state={tab:null,ci:'*',vm:null,host:null,rule:null,sev:null,on:null,theme:null},psel={},pchips={},tables=[],byId={},tabs={},keys=[];
function pl(n,w){return n+' '+w+(n===1?'':'s');}
function has(o,k){return Object.prototype.hasOwnProperty.call(o,k);}
function $$(s,c){return Array.prototype.slice.call((c||d).querySelectorAll(s));}
function el(tag,a,kids){var n=d.createElement(tag);for(var k in a||{}){if(k==='text')n.textContent=a[k];else if(k==='cls')n.className=a[k];else n.setAttribute(k,a[k]);}
(kids||[]).forEach(function(c){if(c!=null)n.appendChild(typeof c==='string'?d.createTextNode(c):c);});return n;}
function key(type,s){s=s.trim();if(!s)return null;var m;
if(type==='num'){m=/^-?\d+(?:\.\d+)?/.exec(s);if(!m)return null;var u=/^-?[\d.]+\s*([KMGT]i?|k)/.exec(s);return parseFloat(m[0])*(u?MULT[u[1]]||1:1);}
if(type==='ver'){m=/\d+(?:[.\-_]\d+)*/.exec(s);return m?m[0].split(/\D/).map(Number):null;}
if(type==='sev'){s=s.toLowerCase();return s in SEV?SEV[s]:null;}return s;}
function cmp(type,a,b){if(type==='num'||type==='sev')return a-b;
if(type==='ver'){for(var i=0;i<Math.max(a.length,b.length);i++){var x=a[i]===undefined?-1:a[i],y=b[i]===undefined?-1:b[i];if(x!==y)return x-y;}return 0;}
return TEXT.compare(a,b);}
function Table(t){var self=this;this.t=t;this.groups=t.classList.contains('rules');
this.units=this.groups?Array.prototype.slice.call(t.tBodies):Array.prototype.slice.call(t.tBodies[0].rows);
this.units.forEach(function(u,i){u._i=i;u._k={};});this.ths=Array.prototype.slice.call(t.tHead.rows[0].cells);
this.col=-1;this.dir=1;this.preds={c:function(u){var c=u.getAttribute('data-c');return c===null||state.ci==='*'||c===state.ci;}};
this.ths.forEach(function(th,i){var b=el('button',{type:'button',cls:'sort'});while(th.firstChild)b.appendChild(th.firstChild);
th.appendChild(b);th.setAttribute('aria-sort','none');b.addEventListener('click',function(){self.sort(i);});
if(th.getAttribute('data-type')==='num'){th.classList.add('r');self.units.forEach(function(u){var c=self.cell(u,i);if(c)c.classList.add('r');});}});
tables.push(this);if(t.id)byId[t.id]=this;}
Table.prototype.cell=function(u,i){return (this.groups?u.rows[0]:u).cells[i];};
Table.prototype.sort=function(i){var self=this,type=this.ths[i].getAttribute('data-type')||'text';
this.dir=this.col===i?-this.dir:1;this.col=i;var dir=this.dir;
this.units.forEach(function(u){if(!(i in u._k)){var c=self.cell(u,i);u._k[i]=c?key(type,c.textContent):null;}});
var sorted=this.units.slice().sort(function(a,b){var x=a._k[i],y=b._k[i];
if(x===null||y===null)return x===y?a._i-b._i:(x===null?1:-1);return cmp(type,x,y)*dir||a._i-b._i;});
var f=d.createDocumentFragment();sorted.forEach(function(u){f.appendChild(u);});(this.groups?this.t:this.t.tBodies[0]).appendChild(f);
this.ths.forEach(function(th,j){th.setAttribute('aria-sort',j===i?(dir>0?'ascending':'descending'):'none');});};
Table.prototype.filter=function(){var self=this,shown=0,total=0;
this.units.forEach(function(u){var inCluster=self.preds.c(u),ok=inCluster;for(var p in self.preds)if(ok&&!self.preds[p](u))ok=false;
u.classList.toggle('hide',!ok);if(ok)shown++;if(inCluster)total++;});
if(this.count)this.count.textContent=shown+' of '+total+' '+FILTERS[this.t.id][1];
return shown;};
function textPred(tbl,q){tbl.preds.q=function(u){if(u._t===undefined)u._t=u.textContent.toLowerCase();return !q.value||u._t.indexOf(q.value.toLowerCase())>=0;};}
function controls(tbl){var id=tbl.t.id,box=el('div',{cls:'controls'}),q=d.createElement('input');
q.type='search';q.placeholder=FILTERS[id][0];q.setAttribute('aria-label',FILTERS[id][0]);
q.addEventListener('input',function(){tbl.filter();counts();});textPred(tbl,q);box.appendChild(q);
tbl.count=el('span',{cls:'count','aria-live':'polite'});var wrap=tbl.t.parentNode;wrap.parentNode.insertBefore(box,wrap);return box;}
function vmKey(i){var v=DATA.vms[i];return (MULTI?DATA.clusters[v.c]+'/':'')+v.ns+'/'+v.n;}
var VMS={};DATA.vms.forEach(function(v,i){VMS[vmKey(i)]=i;});
function vmButton(cell,i){if(!cell.hasAttribute('data-tip')&&DATA.vms[i].tip)cell.setAttribute('data-tip',DATA.vms[i].tip);var b=el('button',{type:'button',cls:'vm'});while(cell.firstChild)b.appendChild(cell.firstChild);
b.addEventListener('click',function(ev){ev.stopPropagation();go({vm:vmKey(i),host:null});});cell.appendChild(b);}
var HOSTS_DATA=DATA.hosts||[];function hostKey(i){var h=HOSTS_DATA[i];return (MULTI?DATA.clusters[h.c]+'/':'')+h.n;}
var HOSTS={};HOSTS_DATA.forEach(function(h,i){HOSTS[hostKey(i)]=i;});
function hostButton(cell,i){if(!cell.hasAttribute('data-tip')&&HOSTS_DATA[i].tip)cell.setAttribute('data-tip',HOSTS_DATA[i].tip);var b=el('button',{type:'button',cls:'vm'});while(cell.firstChild)b.appendChild(cell.firstChild);
b.addEventListener('click',function(ev){ev.stopPropagation();go({host:hostKey(i),vm:null});});cell.appendChild(b);}
function ruleCounts(tb){var all=tb.getAttribute('data-counts').split(';').map(function(x){return x.split(',').map(Number);});
if(state.ci!=='*')return all[+state.ci]||[0,0,0,0];return all.reduce(function(a,b){return a.map(function(x,i){return x+b[i];});},[0,0,0,0]);}
function setupRules(tbl){var box=controls(tbl),sel={},na=false,scope=el('select',{'aria-label':'Scope'}),scopes={};
['critical','warning','info','not evaluable'].forEach(function(s){var b=el('button',{type:'button',cls:'chip','aria-pressed':'false',text:s});
b.addEventListener('click',function(){var on=b.getAttribute('aria-pressed')!=='true';b.setAttribute('aria-pressed',String(on));
if(s==='not evaluable')na=on;else sel[s]=on;tbl.filter();counts();});box.appendChild(b);});
scope.appendChild(el('option',{value:'',text:'All scopes'}));
tbl.units.forEach(function(tb){scopes[tb.getAttribute('data-scope-v')]=1;});
Object.keys(scopes).sort(TEXT.compare).forEach(function(s){scope.appendChild(el('option',{value:s,text:s}));});
scope.addEventListener('change',function(){tbl.filter();counts();});box.appendChild(scope);box.appendChild(tbl.count);
tbl.preds.s=function(tb){var any=sel.critical||sel.warning||sel.info;return (!any||sel[tb.getAttribute('data-sev')])&&
(!na||ruleCounts(tb)[2]>0)&&(!scope.value||tb.getAttribute('data-scope-v')===scope.value);};
var more=el('button',{type:'button',cls:'link more-rules','aria-expanded':'false'}),wrap=tbl.t.parentNode;tbl.all=false;
wrap.parentNode.insertBefore(el('p',{},[more]),wrap.nextSibling);tbl.more=more;
more.addEventListener('click',function(){tbl.all=!tbl.all;tbl.filter();counts();});
tbl.preds.f=function(tb){return tbl.all||na||!!box.querySelector('input').value||ruleCounts(tb)[0]>0;};
tbl.units.forEach(function(tb){var main=tb.rows[0],b=el('button',{type:'button',cls:'exp','aria-expanded':'false','aria-label':'Show details'});
main.cells[0].insertBefore(b,main.cells[0].firstChild);
main.addEventListener('click',function(ev){if(ev.target.closest('a,button.vm')&&ev.target!==b)return;toggleRule(tb);});});}
function toggleRule(tb,open){open=open===undefined?!tb.classList.contains('open'):open;tb.classList.toggle('open',open);
tb.rows[0].querySelector('button.exp').setAttribute('aria-expanded',String(open));var det=tb.querySelector('details');if(open&&det)det.open=true;}
function updateRules(){var tbl=byId.rules;if(!tbl)return;tbl.units.forEach(function(tb){var c=ruleCounts(tb),cells=tb.rows[0].cells;
cells[4].textContent=c[3];cells[5].textContent=c[0];cells[6].textContent=c[1];cells[7].textContent=c[2];tb._k={};});}
function moreLabel(){var tbl=byId.rules;if(!tbl||!tbl.more)return;var n=tbl.units.filter(function(tb){return tbl.preds.c(tb)&&!ruleCounts(tb)[0];}).length;
tbl.more.textContent=(tbl.all?'Hide':'Show')+' rules without findings ('+n+')';tbl.more.setAttribute('aria-expanded',String(tbl.all));tbl.more.parentNode.classList.toggle('hide',!n);}
function setupProblems(tbl){var box=controls(tbl),opts={kind:{},scope:{}},sels={};
['critical','warning','info'].forEach(function(s){var b=el('button',{type:'button',cls:'chip','aria-pressed':'false',text:s});pchips[s]=b;
b.addEventListener('click',function(){psel[s]=b.getAttribute('aria-pressed')!=='true';b.setAttribute('aria-pressed',String(psel[s]));
var on=Object.keys(psel).filter(function(k){return psel[k];});state.sev=on.length===1?on[0]:null;history.replaceState(null,'',hashOf(state));tbl.filter();counts();});box.appendChild(b);});
// 0.14.0: findings on a running VM only (the VM state column), with the other filters
if(tbl.units.some(function(u){return u.getAttribute('data-kind')==='VM';})){var rb=el('button',{type:'button',cls:'chip run','aria-pressed':'false',text:'Running VMs only','data-tip':HELP.run||'Running VMs only'});
rb.addEventListener('click',function(){tbl.runOnly=rb.getAttribute('aria-pressed')!=='true';rb.setAttribute('aria-pressed',String(tbl.runOnly));tbl.filter();counts();});box.appendChild(rb);}
tbl.preds.r=function(u){return !tbl.runOnly||/^(Running|Migrating|Paused)$/.test(u.getAttribute('data-vmstate')||'');};
tbl.units.forEach(function(u){opts.kind[u.getAttribute('data-kind')]=1;opts.scope[u.getAttribute('data-scope-v')]=1;});
[['kind','All kinds','Target kind'],['scope','All themes','Theme']].forEach(function(o){var x=el('select',{'aria-label':o[2]});sels[o[0]]=x;
x.appendChild(el('option',{value:'',text:o[1]}));Object.keys(opts[o[0]]).sort(TEXT.compare).forEach(function(v){x.appendChild(el('option',{value:v,text:v}));});
x.addEventListener('change',function(){if(o[0]==='scope'){go({theme:x.value||null});return;}tbl.filter();counts();});box.appendChild(x);});box.appendChild(tbl.count);
tbl.themeSel=sels.scope;var pf=el('span',{cls:'pfilter hide'}),pft=el('span'),pfx=el('button',{type:'button',cls:'link',text:'clear'});
pf.appendChild(pft);pf.appendChild(pfx);box.appendChild(pf);tbl.pf=pf;tbl.pft=pft;pfx.addEventListener('click',function(){go({rule:null,on:null});});
tbl.preds.m=function(u){if(state.tab!=='problems')return true;var n=u.getAttribute('data-node');
return (!state.rule||u.getAttribute('data-rule')===state.rule)&&(!state.on||n===state.on);};
tbl.preds.s=function(u){var any=psel.critical||psel.warning||psel.info;return (!any||psel[u.getAttribute('data-fsev')])&&
(!sels.kind.value||u.getAttribute('data-kind')===sels.kind.value)&&(!sels.scope.value||u.getAttribute('data-scope-v')===sels.scope.value);};
var rc=tbl.ths.map(function(th){return th.textContent;}).indexOf('Rule');
tbl.units.forEach(function(u){var b=el('button',{type:'button',cls:'exp','aria-expanded':'false','aria-label':'Show the fix'}),cell=u.cells[rc];
cell.insertBefore(b,cell.firstChild);b.addEventListener('click',function(){var det=u.querySelector('td.det'),f=det.querySelector('.fix'),open=!f;
b.setAttribute('aria-expanded',String(open));if(f){det.removeChild(f);return;}var sp=d.getElementById('rule-'+u.getAttribute('data-rule'));
sp=sp&&sp.querySelector('p.fx');if(sp){f=sp.cloneNode(true);f.className='fix';det.appendChild(f);}});});}
function setSev(s){['critical','warning','info'].forEach(function(k){psel[k]=k===s;if(pchips[k])pchips[k].setAttribute('aria-pressed',String(k===s));});
if(byId.problems){byId.problems.filter();counts();}}
function counts(){moreLabel();[['problems','problems'],['findings','rules'],['vms','vms'],['hosts','hosts'],['drivers','drivers']].forEach(function(p){var t=byId[p[1]],c=tabs[p[0]]&&tabs[p[0]]._cnt;
if(!t||!c)return;c.textContent=t.units.filter(function(u){return !u.classList.contains('hide');}).length;c.classList.remove('hide');});
var c=tabs.collection&&tabs.collection._cnt;if(c){var n=DATA.errs.reduce(function(a,x,i){return a+(state.ci==='*'||+state.ci===i?x:0);},0);
c.textContent=n;c.classList.toggle('hide',!n);c.classList.add('warn');}}
function applyCluster(){$$('[data-scope]').forEach(function(n){var s=n.getAttribute('data-scope'),only=n.hasAttribute('data-only');
n.classList.toggle('hide',!(s==='*'?state.ci==='*':(only?state.ci===s:(state.ci==='*'||state.ci===s))));});
updateRules();tables.forEach(function(t){t.filter();});counts();}
// help layer: one tooltip for every element with data-tip (hover, keyboard focus, touch; Escape closes)
var HELP=DATA.help||{sev:{},st:{}};
function ruleTip(n,rid){var c=d.getElementById('rule-'+rid);c=c&&c.rows[0].cells[0];if(c&&c.getAttribute('data-tip'))n.setAttribute('data-tip',c.getAttribute('data-tip'));return n;}
function sevBadge(s){return el('span',{cls:s,text:s.toUpperCase(),'data-tip':HELP.sev[s]||s});}
var tip=el('div',{cls:'hr-tip hide',role:'tooltip',id:'hr-tip'}),tipFor=null,tipByFocus=false;d.body.appendChild(tip);
function showTip(t){var text=t.getAttribute('data-tip');if(!text)return;if(tipFor&&tipFor!==t)tipFor.removeAttribute('aria-describedby');
while(tip.firstChild)tip.removeChild(tip.firstChild);var lines=text.split('\n');tip.appendChild(el('b',{text:lines[0]}));
lines.slice(1).forEach(function(l){tip.appendChild(el('span',{text:l}));});tip.classList.remove('hide');tipFor=t;t.setAttribute('aria-describedby','hr-tip');
var r=t.getBoundingClientRect(),w=tip.offsetWidth,h=tip.offsetHeight,vw=root.clientWidth,vh=root.clientHeight;
var x=Math.min(Math.max(4,r.left),vw-w-4),y=r.bottom+6;if(y+h>vh-4)y=Math.max(4,r.top-h-6);tip.style.left=Math.max(4,x)+'px';tip.style.top=y+'px';}
function hideTip(){if(tipFor)tipFor.removeAttribute('aria-describedby');tipFor=null;tip.classList.add('hide');}
function tipOf(n){return n&&n.closest?n.closest('[data-tip]'):null;}
d.addEventListener('pointerover',function(ev){var t=tipOf(ev.target);if(t){showTip(t);tipByFocus=false;}else if(ev.pointerType!=='touch')hideTip();});
d.addEventListener('pointerout',function(ev){if(tipFor&&ev.pointerType!=='touch'&&!(ev.relatedTarget&&tipFor.contains(ev.relatedTarget)))hideTip();});
d.addEventListener('pointerdown',function(ev){if(ev.pointerType==='touch'){var t=tipOf(ev.target);if(t){showTip(t);tipByFocus=false;}else hideTip();}});
d.addEventListener('focusin',function(ev){var t=tipOf(ev.target);if(t){showTip(t);tipByFocus=true;}else hideTip();});
d.addEventListener('focusout',hideTip);window.addEventListener('scroll',function(){if(tipFor)showTip(tipFor);},true);
// Escape: a tip opened by hover or touch is its own layer and closes alone; one that follows keyboard focus
// closes with the panel in the same keypress
d.addEventListener('keydown',function(ev){if(ev.key==='Escape'&&tipFor){var own=!tipByFocus;hideTip();if(own)ev.stopPropagation();}},true);
// tabs
var bar=el('div',{cls:'tabbar'}),list=el('div',{role:'tablist','aria-label':'Report sections'}),order=[];bar.appendChild(list);
$$('section.panel').forEach(function(p){var t=p.getAttribute('data-tab'),cnt=el('span',{cls:'cnt hide'});
var b=el('button',{type:'button',role:'tab',id:'tab-'+t,'aria-controls':p.id,'aria-selected':'false',tabindex:'-1'},[p.getAttribute('data-label'),cnt]);
b._cnt=cnt;b._panel=p;tabs[t]=b;order.push(t);list.appendChild(b);p.setAttribute('role','tabpanel');p.setAttribute('aria-labelledby',b.id);
p.setAttribute('tabindex','0');p.hidden=true;b.addEventListener('click',function(){go({tab:t,vm:null,host:null,rule:null,on:null,theme:null});});});
list.addEventListener('keydown',function(ev){var i=order.indexOf(state.tab),j={ArrowRight:(i+1)%order.length,ArrowLeft:(i-1+order.length)%order.length,Home:0,End:order.length-1}[ev.key];
if(j===undefined)return;ev.preventDefault();go({tab:order[j],vm:null,host:null,rule:null});tabs[order[j]].focus();});
var clusterSel=null;if(MULTI){clusterSel=el('select',{id:'hr-cluster'});clusterSel.appendChild(el('option',{value:'*',text:'All clusters'}));
DATA.clusters.forEach(function(n,i){clusterSel.appendChild(el('option',{value:String(i),text:n}));});
clusterSel.addEventListener('change',function(){go({ci:clusterSel.value,vm:null,host:null});});bar.appendChild(el('label',{'for':'hr-cluster'},['Cluster ']));bar.appendChild(clusterSel);}
var toc=d.querySelector('nav.toc');toc.parentNode.replaceChild(bar,toc);
// theme switch: the system setting until the reader chooses, then the stored choice
var dark=window.matchMedia?window.matchMedia('(prefers-color-scheme: dark)'):null;
function isDark(){var t=root.getAttribute('data-theme');return t?t==='dark':!!(dark&&dark.matches);}
var themeBtn=el('button',{type:'button',cls:'theme','aria-pressed':String(isDark()),'data-tip':'Switch between the light and dark theme (the choice is remembered in this browser; print is always light)',text:'Dark theme'});
themeBtn.addEventListener('click',function(){var t=isDark()?'light':'dark';root.setAttribute('data-theme',t);themeBtn.setAttribute('aria-pressed',String(t==='dark'));
try{localStorage.setItem('hr-theme',t);}catch(e){}});
if(dark&&dark.addEventListener)dark.addEventListener('change',function(){themeBtn.setAttribute('aria-pressed',String(isDark()));});
d.querySelector('header').appendChild(themeBtn);
// tables
$$('main table').forEach(function(t){if(t.tHead&&t.tBodies.length)new Table(t);});
['vms','drivers','guestnics'].forEach(function(id){var t=byId[id];if(!t)return;controls(t).appendChild(t.count);
var col=t.ths.map(function(th){return th.classList.contains('vmname');}).indexOf(true);
t.units.forEach(function(r){var c=r.cells[col];if(c&&r.hasAttribute('data-vm'))vmButton(c,+r.getAttribute('data-vm'));});});
if(byId.hosts){var ht=byId.hosts;controls(ht).appendChild(ht.count);var hcol=ht.ths.map(function(th){return th.classList.contains('hostname');}).indexOf(true);
ht.units.forEach(function(r){var c=r.cells[hcol];if(c&&r.hasAttribute('data-host'))hostButton(c,+r.getAttribute('data-host'));});}
['drivers','guestnics'].forEach(function(id){var det=byId[id]&&byId[id].t.closest('details');if(det)det.open=true;});
if(byId.rules)setupRules(byId.rules);if(byId.problems)setupProblems(byId.problems);
$$('td[data-vm],.vmref[data-vm]').forEach(function(c){vmButton(c,+c.getAttribute('data-vm'));});
$$('#rules td[data-host],#problems td[data-host],.view td[data-host]').forEach(function(c){hostButton(c,+c.getAttribute('data-host'));});
// chart marks: hover is the generic tooltip; a click (or Enter/Space) opens what the mark stands for
function markGo(m){if(m.hasAttribute('data-vm')){go({vm:vmKey(+m.getAttribute('data-vm')),host:null});return;}
if(m.hasAttribute('data-host')){go({host:hostKey(+m.getAttribute('data-host')),vm:null});return;}
if(m.hasAttribute('data-prule'))go({tab:'problems',rule:m.getAttribute('data-prule'),on:m.getAttribute('data-phost'),theme:null,sev:null,vm:null,host:null,ci:m.hasAttribute('data-pc')?m.getAttribute('data-pc'):state.ci});}
$$('[data-mark]').forEach(function(m){if(m.hasAttribute('data-vm')&&!m.hasAttribute('data-tip')&&DATA.vms[+m.getAttribute('data-vm')])m.setAttribute('data-tip',DATA.vms[+m.getAttribute('data-vm')].tip);
if(m.hasAttribute('data-host')&&!m.hasAttribute('data-tip')&&HOSTS_DATA[+m.getAttribute('data-host')])m.setAttribute('data-tip',HOSTS_DATA[+m.getAttribute('data-host')].tip);
m.setAttribute('tabindex','0');m.setAttribute('role','button');
m.addEventListener('click',function(ev){ev.stopPropagation();markGo(m);});
m.addEventListener('keydown',function(ev){if(ev.key==='Enter'||ev.key===' '){ev.preventDefault();markGo(m);}});});
// cluster map: memory or vCPU
$$('.cmap').forEach(function(v,n){var figs=$$('figure.mapfig',v);if(figs.length<2)return;var box=el('div',{cls:'controls',role:'radiogroup','aria-label':'Size of the VM segments'},['Size: ']);
[['mem','memory'],['vcpu','vCPU']].forEach(function(m,j){var id='hr-measure-'+n+'-'+m[0],r=el('input',{type:'radio',name:'hr-measure-'+n,id:id,value:m[0]});r.checked=!j;
r.addEventListener('change',function(){figs.forEach(function(f){f.classList.toggle('hide',f.getAttribute('data-measure')!==m[0]);});});
box.appendChild(r);box.appendChild(el('label',{'for':id,text:m[1]}));});v.insertBefore(box,v.firstChild);figs[1].classList.add('hide');});
d.addEventListener('click',function(ev){var hl=ev.target.closest('a.heatlink');if(hl){ev.preventDefault();
var hv=$$('.view[id^="hm-"]').filter(function(v){return v.offsetParent!==null;})[0];if(hv)hv.scrollIntoView({block:'start'});return;}
var a=ev.target.closest('a[href^="#p-"],a[href^="#rule-"]');if(!a)return;ev.preventDefault();
var h=a.getAttribute('href').slice(1),sv=a.getAttribute('data-sev'),th=a.getAttribute('data-theme');
if(sv){go({tab:'problems',vm:null,host:null,rule:null,on:null,theme:null,sev:sv});setSev(sv);return;}
if(th!==null){go({tab:'problems',vm:null,host:null,rule:null,on:null,theme:th,sev:null});setSev(null);return;}
var pr=a.getAttribute('data-prule');if(pr!==null){go({tab:'problems',vm:null,host:null,rule:pr,on:null,theme:null,sev:null});setSev(null);return;}
go(h.indexOf('p-')===0?{tab:h.slice(2),vm:null,host:null,rule:null,on:null,theme:null}:{tab:'findings',vm:null,host:null,rule:h.slice(5),on:null,theme:null});});
// side panel
var back=el('div',{cls:'backdrop hide'}),panel=el('div',{cls:'vmpanel hide',role:'dialog','aria-modal':'true','aria-labelledby':'vmp-title'}),opener=null;
d.body.appendChild(back);d.body.appendChild(panel);back.addEventListener('click',function(){go({vm:null,host:null});});
function dl(rows){var x=el('dl',{cls:'hw'});rows.forEach(function(r){x.appendChild(el('dt',{text:r[0]}));x.appendChild(el('dd',{text:String(r[1])}));});return x;}
function openVm(i){var v=DATA.vms[i];if(!opener)opener=d.activeElement;while(panel.firstChild)panel.removeChild(panel.firstChild);
var close=el('button',{type:'button',cls:'close',text:'Close'});close.addEventListener('click',function(){go({vm:null,host:null});});
panel.appendChild(el('div',{cls:'top'},[el('div',{},[el('h2',{id:'vmp-title',text:v.n}),
el('p',{cls:'meta',text:'Namespace '+v.ns+(MULTI?', cluster '+DATA.clusters[v.c]:'')})]),close]));
panel.appendChild(el('h3',{text:'Hardware'}));
panel.appendChild(dl([['OS',v.os||'unknown'],['State',v.st],['Node',v.node||'none'],
['vCPU',v.cpu[0]+' ('+pl(v.cpu[1],'socket')+', '+pl(v.cpu[2],'core')+', '+pl(v.cpu[3],'thread')+')'],['Memory',v.mem+' GiB'],
['CPU model',v.model||'cluster default'],['Dedicated CPU',v.ded?'yes':'no'],['Machine type',v.mt||'default'],['Firmware',v.fw],
['QoS class',v.qos||'unknown'],['Guest agent',v.agent===null?'unknown':(v.agent?'connected':'not connected')],
['Disks',v.disks.map(function(x){return x[0]+': '+x[1]+' '+x[2]+(x[3]?' ('+x[3]+')':'');}).join('\n')||'none'],
['NICs',v.nics.map(function(x){return x[0]+': '+x[1]+(x[2]?' on '+x[2]:'');}).join('\n')||'none']]));
var found=$$('#rules td[data-vm="'+i+'"]').map(function(c){var tb=c.closest('tbody.rule'),row=c.parentNode;
return {tb:tb,sev:tb.getAttribute('data-sev'),detail:row.cells[row.cells.length-1].textContent};});
panel.appendChild(el('h3',{text:'Findings ('+found.length+')'}));if(!found.length)panel.appendChild(el('p',{cls:'note',text:'No finding.'}));
['critical','warning','info'].forEach(function(s){var fs=found.filter(function(f){return f.sev===s;});if(!fs.length)return;
var ul=el('ul');fs.forEach(function(f){var rid=f.tb.id.slice(5),link=el('button',{type:'button',cls:'link',text:rid}),fx=f.tb.querySelector('p.fx');
link.addEventListener('click',function(){go({tab:'findings',vm:null,rule:rid});});
var li=el('li',{},[sevBadge(s),' ',ruleTip(link,rid),' '+f.tb.rows[0].cells[1].textContent]);
if(f.detail)li.appendChild(el('div',{cls:'det',text:f.detail}));if(fx){var p=fx.cloneNode(true);p.className='fix';li.appendChild(p);}ul.appendChild(li);});panel.appendChild(ul);});
panel.appendChild(el('h3',{text:'Recent warnings'+(v.ev?' ('+v.ev.length+')':'')}));
if(!v.ev||!v.ev.length)panel.appendChild(el('p',{cls:'note',text:v.ev?'No Warning event.':'Events not read for this namespace.'}));
else{var eu=el('ul');v.ev.forEach(function(x){eu.appendChild(el('li',{},[el('b',{text:x[0]}),' x'+x[1]+(x[2]?', last '+x[2]:'')+' on '+x[3],el('div',{cls:'det',text:x[4]})]));});panel.appendChild(eu);}
panel.appendChild(el('h3',{text:'Guest drivers'}));
if(v.d.length){var tb=el('tbody');v.d.forEach(function(x){tb.appendChild(el('tr',{},x.map(function(c){return el('td',{text:c});})));});
panel.appendChild(el('table',{},[el('thead',{},[el('tr',{},['driver','version','date','source','signature'].map(function(h){return el('th',{text:h});}))]),tb]));}
else panel.appendChild(el('p',{cls:'note',text:'No driver data: '+(v.why||'unknown')+'.'}));
panel.appendChild(el('h3',{text:'Guest software'}));
if(v.gs&&v.gs.length){var su=el('ul');v.gs.forEach(function(x){su.appendChild(el('li',{},[el('b',{text:x[0]}),' '+x[1]]));});panel.appendChild(su);}
else panel.appendChild(el('p',{cls:'note',text:v.gs?'Nothing found (VMware Tools, cloudbase-init, non-present VMware devices).':'No guest software data: '+(v.gsw||'unknown')+'.'}));
panel.classList.remove('hide');back.classList.remove('hide');close.focus();}
function findingsList(cells){var found=cells.map(function(c){var tb=c.closest('tbody.rule'),row=c.parentNode;
return {tb:tb,sev:row.getAttribute('data-fsev')||tb.getAttribute('data-sev'),detail:row.cells[row.cells.length-1].textContent};});
panel.appendChild(el('h3',{text:'Findings ('+found.length+')'}));if(!found.length)panel.appendChild(el('p',{cls:'note',text:'No finding.'}));
['critical','warning','info'].forEach(function(s){var fs=found.filter(function(f){return f.sev===s;});if(!fs.length)return;
var ul=el('ul');fs.forEach(function(f){var rid=f.tb.id.slice(5),link=el('button',{type:'button',cls:'link',text:rid}),fx=f.tb.querySelector('p.fx');
link.addEventListener('click',function(){go({tab:'findings',vm:null,host:null,rule:rid});});
var li=el('li',{},[sevBadge(s),' ',ruleTip(link,rid),' '+f.tb.rows[0].cells[1].textContent]);
if(f.detail)li.appendChild(el('div',{cls:'det',text:f.detail}));if(fx){var p=fx.cloneNode(true);p.className='fix';li.appendChild(p);}ul.appendChild(li);});panel.appendChild(ul);});}
function openHost(i){var h=HOSTS_DATA[i];if(!opener)opener=d.activeElement;while(panel.firstChild)panel.removeChild(panel.firstChild);
var close=el('button',{type:'button',cls:'close',text:'Close'});close.addEventListener('click',function(){go({vm:null,host:null});});
panel.appendChild(el('div',{cls:'top'},[el('div',{},[el('h2',{id:'vmp-title',text:h.n}),
el('p',{cls:'meta',text:'Host'+(MULTI?', cluster '+DATA.clusters[h.c]:'')})]),close]));
function topicDl(topic){if(!topic[1].length)return;panel.appendChild(el('h3',{text:topic[0]}));var x=el('dl',{cls:'hw'});
topic[1].forEach(function(r){x.appendChild(el('dt',{text:r[0]}));var dd=el('dd',{text:r[1]});
if(r[2]&&r[2].length)dd.appendChild(el('span',{cls:'src',text:r[2][0]+(r[2][1]?', '+r[2][1]:'')}));x.appendChild(dd);});panel.appendChild(x);}
topicDl(h.t[0]);findingsList($$('#rules td[data-host="'+i+'"]'));h.t.slice(1).forEach(topicDl);
panel.appendChild(el('h3',{text:'Sources'}));panel.appendChild(dl(h.s.map(function(r){return [r[0],r[1]+(r[2]?': '+r[2]:'')+(r[3]?' ('+r[3]+')':'')];})));
panel.classList.remove('hide');back.classList.remove('hide');close.focus();}
function closeVm(){panel.classList.add('hide');back.classList.add('hide');if(opener&&d.contains(opener))opener.focus();opener=null;}
panel.addEventListener('keydown',function(ev){if(ev.key!=='Tab')return;var f=$$('button,a[href],input,select',panel);if(!f.length)return;
var first=f[0],last=f[f.length-1];if(ev.shiftKey&&d.activeElement===first){ev.preventDefault();last.focus();}else if(!ev.shiftKey&&d.activeElement===last){ev.preventDefault();first.focus();}});
d.addEventListener('keydown',function(ev){if(ev.key==='Escape'&&(state.vm!==null||state.host!==null))go({vm:null,host:null});});
// state in the URL hash: #tab=vms&c=<cluster>&vm=<ns/name>
function parseHash(){var h=location.hash.slice(1),s={tab:DATA.nf&&tabs.problems?'problems':'summary',ci:'*',vm:null,host:null,rule:null,sev:null,on:null,theme:null};
if(h.indexOf('=')<0){if(h.indexOf('p-')===0&&has(tabs,h.slice(2)))s.tab=h.slice(2);else if(h.indexOf('rule-')===0){s.tab='findings';s.rule=decodeURIComponent(h.slice(5));}return s;}
h.split('&').forEach(function(kv){var i=kv.indexOf('='),k=kv.slice(0,i),v;try{v=decodeURIComponent(kv.slice(i+1));}catch(e){return;}
if(k==='tab'&&has(tabs,v))s.tab=v;else if(k==='c'){var n=DATA.clusters.indexOf(v);if(n>=0)s.ci=String(n);}else if(k==='vm'&&has(VMS,v))s.vm=v;else if(k==='host'&&has(HOSTS,v))s.host=v;else if(k==='rule')s.rule=v;else if(k==='sev'&&has(SEV,v))s.sev=v;else if(k==='on')s.on=v;else if(k==='theme')s.theme=v;});
if(s.tab!=='problems'){s.on=null;s.theme=null;}return s;}
function hashOf(s){var p=['tab='+s.tab];if(s.ci!=='*')p.push('c='+encodeURIComponent(DATA.clusters[+s.ci]));
if(s.vm)p.push('vm='+encodeURIComponent(s.vm));if(s.host)p.push('host='+encodeURIComponent(s.host));if(s.rule)p.push('rule='+encodeURIComponent(s.rule));if(s.tab==='problems'){if(s.sev)p.push('sev='+s.sev);if(s.on)p.push('on='+encodeURIComponent(s.on));if(s.theme)p.push('theme='+encodeURIComponent(s.theme));}return '#'+p.join('&');}
function go(ch){var s={tab:state.tab,ci:state.ci,vm:state.vm,host:state.host,rule:state.rule,sev:state.sev,on:state.on,theme:state.theme};for(var k in ch)s[k]=ch[k];
var h=hashOf(s);if(location.hash!==h)history.pushState(null,'',h);apply(s);}
function problemFilter(){var t=byId.problems;if(!t)return;var sel=t.themeSel,th=state.tab==='problems'&&state.theme||'';
if(th&&!$$('option',sel).some(function(o){return o.value===th;}))th='';sel.value=th;
var r=state.tab==='problems'?state.rule:null,o=state.tab==='problems'?state.on:null;t.pf.classList.toggle('hide',!r&&!o);
t.pft.textContent=(r?'Rule '+r:'All rules')+(o?(o==='~'?', VMs without host':o==='*'?'':', on '+o):'');t.filter();counts();}
function apply(s){if(s.ci!==state.ci){state.ci=s.ci;if(clusterSel)clusterSel.value=s.ci;applyCluster();}
var pchanged=s.tab!==state.tab||s.rule!==state.rule||s.on!==state.on||s.theme!==state.theme;
if(s.tab!==state.tab){order.forEach(function(t){var on=t===s.tab;tabs[t].setAttribute('aria-selected',String(on));tabs[t].tabIndex=on?0:-1;tabs[t]._panel.hidden=!on;});state.tab=s.tab;}
if(s.sev!==state.sev){state.sev=s.sev;setSev(s.sev);}
if(s.tab==='findings'&&s.rule&&s.rule!==state.rule){var tb=d.getElementById('rule-'+s.rule);if(tb){if(byId.rules&&!ruleCounts(tb)[0]){byId.rules.all=true;byId.rules.filter();counts();}tb.classList.remove('hide');toggleRule(tb,true);tb.rows[0].scrollIntoView({block:'center'});}}
state.rule=s.rule;state.on=s.on;state.theme=s.theme;if(pchanged)problemFilter();
if(s.vm!==state.vm||s.host!==state.host){state.vm=s.vm;state.host=s.host;
if(s.vm!==null)openVm(VMS[s.vm]);else if(s.host!==null)openHost(HOSTS[s.host]);else closeVm();}}
window.addEventListener('popstate',function(){apply(parseHash());});window.addEventListener('hashchange',function(){apply(parseHash());});
// print: everything expanded, then back to the previous state
var wasOpen=[];window.addEventListener('beforeprint',function(){wasOpen=$$('details').filter(function(x){return !x.open;});wasOpen.forEach(function(x){x.open=true;});});
window.addEventListener('afterprint',function(){wasOpen.forEach(function(x){x.open=false;});wasOpen=[];});
$$('a[href^="#rule-"]:not([data-tip])').forEach(function(a){ruleTip(a,a.getAttribute('href').slice(6));});
$$('span.critical,span.warning,span.info').forEach(function(b){if(!b.hasAttribute('data-tip'))b.setAttribute('data-tip',HELP.sev[b.className]||b.className);});
$$('span.st').forEach(function(b){var k=b.className.split(' ')[1];if(HELP.st[k])b.setAttribute('data-tip',HELP.st[k]);});
applyCluster();apply(parseHash());
})();
"""
