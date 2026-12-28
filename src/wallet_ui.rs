//! Desktop wallet, a single page served by the node.
//!
//! # What this page is
//!
//! The screen someone sees after double-clicking the application. They must be
//! able to receive and send Q21 without ever opening a terminal. Nothing more:
//! five views — balance, receive, send, history, information — and no feature
//! that does not directly serve one of the five.
//!
//! # Three decisions that explain the rest of the file
//!
//! **No external resource.** No font, no stylesheet, no remote script. A
//! wallet page that calls a CDN tells that CDN every time its owner opens the
//! wallet, and gives it the power to replace the code that handles the funds.
//! The rule is enforced by a test, not by vigilance.
//!
//! **Almost no browser storage.** The only thing kept is the session token,
//! in `localStorage`, partitioned by origin — hence by port, drawn at random
//! on each launch. Without it, a simple refresh made the wallet unusable; and
//! since the launcher's link works only once, a tab closed by mistake could no
//! longer be reopened until the program was restarted. What is stored there
//! outlives nothing useful: the token is drawn on each run and dies with it.
//! What a browser keeps after the node stops is an inert string, erased at the
//! first refusal.
//!
//! `indexedDB` and cookies remain forbidden, and nothing but that token is
//! stored. The seed and the passphrase never leave the node — **this page**
//! never sees them at any point.
//!
//! The distinction matters since `setup.rs` exists. The setup page does
//! receive the passphrase as it is typed, and shows the backup code so that it
//! can be written down; it lives only for the duration of that exchange, and
//! the header of that module states what this costs. This file keeps its
//! property nearly intact: once the wallet is open, the only secret that
//! crosses the browser is the backup code its holder types, of their own
//! accord, to check the sheet against the wallet (Info → Check my backup).
//! It is typed, never pasted, into a field that shows only its beginning and
//! its last four characters; the page keeps it in one variable, emptied
//! before the request even leaves, after two minutes without a keystroke and
//! whenever the tab, the section or the page goes away. It leaves in the body
//! of one request to the node on this machine, which answers yes or no and
//! nothing else.
//!
//! **No float on an amount.** `0.1 + 0.2 != 0.3` in IEEE 754, and a
//! `parseFloat` on a balance loses units. All the monetary arithmetic of this
//! page goes through `BigInt`, and the body of the send request is assembled
//! by hand so that the digits go out as they are — `JSON.stringify` of a big
//! integer would already be one conversion too many.
//!
//! # The access token
//!
//! The launcher opens the browser on `127.0.0.1:PORT/#<token>`. The fragment
//! is never sent to the server: it appears neither in an intermediary's logs
//! nor in the `Referer` header. The page reads it, **immediately erases the
//! fragment from the address bar**, and then presents it as
//! `Authorization: Bearer`. If it is missing, the page asks for it in a field
//! of the page — never in a browser dialog, which has neither the style nor
//! the discretion of a password field.
//!
//! # Languages
//!
//! The page is written in American English, which is the source language: all
//! the text in the HTML and the script is English. French and Japanese are
//! translations, selectable from the header. They are applied in the browser
//! by matching the displayed English text against tables keyed by that text
//! (`I18N`, exact matches; `I18N_PREFIXES`, messages with a variable tail;
//! `I18N_PATTERNS`, sentences built around numbers). A text missing from the
//! tables is shown in English.

/// The complete wallet page. No external resource, by construction.
pub const PAGE: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Q21 — wallet</title>
<style>
/* =========================================================================
   Q21 — desktop wallet
   =========================================================================

   The approach: this must look like an application, not a document. A bar
   at the top that never moves, a navigation column on the left on a large
   screen and a bar at the bottom on a phone, cards laid on a dark
   background. The colors remain the project's own — Q21 green pushed toward
   a brighter mint, violet for anything post-quantum — and nothing is loaded
   from outside: no font, no image, no stylesheet.
   ========================================================================= */

:root{
  /* One theme, Phosphore: the look chosen for the wallet V1 on 27/12/2026.
     Black ground, phosphor green, the lattice of the logo. It no longer
     follows the system's light or dark preference: the identity is the
     same on every computer. */
  color-scheme: dark;
  --bg:#07090a; --veil:transparent;
  --card:#0e1311; --card-2:#0b100d;
  --border:#1c2a22; --border-strong:#2a3f33;
  --text:#e8f1ec; --soft:#b9cbc2; --muted:#8fa39a;
  --accent:#4bf29a; --accent-bright:#9cffc8; --accent-bg:#10261a;
  --quantum:#9cffc8; --quantum-bg:#10261a;
  --warn:#f2c14e; --warn-bg:#241d0a;
  --danger:#ff7a6b; --danger-bg:#2a1512;
  --shadow:0 1px 0 rgba(75,242,154,.04) inset, 0 18px 40px -24px rgba(0,0,0,.9);
  --rail:236px;
  --sans:ui-sans-serif,-apple-system,BlinkMacSystemFont,"Segoe UI Variable Text",
    "Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;
  --mono:ui-monospace,SFMono-Regular,"SF Mono",Menlo,Consolas,"Liberation Mono",monospace;
}

*{box-sizing:border-box}
html,body{height:100%}
body{
  margin:0;background:var(--bg);color:var(--text);
  font-family:var(--sans);font-size:15px;line-height:1.55;
  -webkit-font-smoothing:antialiased;text-rendering:optimizeLegibility;
}
body::before{
  content:"";position:fixed;inset:0;background:var(--veil);pointer-events:none;z-index:0;
}
.shell{position:relative;z-index:1;min-height:100%;display:flex;flex-direction:column}

/* ---- Top bar ----------------------------------------------------------- */
header{
  position:sticky;top:0;z-index:20;background:color-mix(in srgb,var(--bg) 86%,transparent);
  backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);
  border-bottom:1px solid var(--border);
}
.bar{max-width:1180px;margin:0 auto;padding:.7rem 1rem;display:flex;align-items:center;gap:.9rem}
.logo{display:flex;align-items:center;gap:.55rem;font-weight:700;letter-spacing:-.02em;font-size:1.05rem}
.mark{width:2rem;height:2rem;flex:0 0 auto;display:block}
h1{font-size:inherit;font-weight:inherit;margin:0;letter-spacing:inherit}
.net-tag{margin-left:.15rem;font-family:var(--mono);font-size:.66rem;font-weight:600;
  letter-spacing:.08em;text-transform:uppercase;color:var(--accent);
  background:var(--accent-bg);padding:.18rem .45rem;border-radius:5px;white-space:nowrap}
.bar .push{margin-left:auto}
/* On a phone the bar holds the logo and the languages, and the state of the
   connection takes the line below: on one line, the flags were pushed off a
   375-pixel screen. */
.bar{flex-wrap:wrap;row-gap:.3rem}
.bar .pulse{order:3;flex-basis:100%;margin-left:0}
.bar .languages{margin-left:auto}
@media(min-width:640px){
  .bar{flex-wrap:nowrap}
  .bar .pulse{order:0;flex-basis:auto;margin-left:auto}
  .bar .languages{margin-left:.75rem}
}
.pulse{display:flex;align-items:center;gap:.45rem;font-size:.76rem;color:var(--soft);
  font-variant-numeric:tabular-nums;white-space:nowrap}
.dot{width:.5rem;height:.5rem;border-radius:50%;background:var(--muted);flex:0 0 auto}
.dot.green{background:var(--accent);box-shadow:0 0 0 3px var(--accent-bg)}
.dot.orange{background:var(--warn);box-shadow:0 0 0 3px var(--warn-bg)}
.dot.red{background:var(--danger);box-shadow:0 0 0 3px var(--danger-bg)}
/* The green dot breathes when all is well: a frozen indicator cannot be told
   apart from a dead page. */
.dot.green{animation:breathe 2.6s ease-in-out infinite}
@keyframes breathe{0%,100%{opacity:1}50%{opacity:.45}}
@media(prefers-reduced-motion:reduce){.dot.green{animation:none}}
.pulse b{font-weight:600;color:var(--text)}
.pulse.off b{color:var(--danger)}
.pulse.sync b{color:var(--warn)}
.pulse.ok b{color:var(--accent)}

/* --- The catch-up banner ------------------------------------------------ */
.catchup{background:var(--card);border:1px solid var(--warn);border-radius:16px;
  padding:1.15rem 1.25rem;margin-bottom:1rem;box-shadow:var(--shadow)}
.catchup .head{display:flex;align-items:center;gap:.75rem}
.catchup h3{margin:0;flex:1}
.spinner{width:1.15rem;height:1.15rem;border:2px solid var(--border-strong);
  border-top-color:var(--warn);border-radius:50%;flex:0 0 auto;
  animation:turn .8s linear infinite}
@keyframes turn{to{transform:rotate(360deg)}}
@media(prefers-reduced-motion:reduce){.spinner{animation:none;border-top-color:var(--border-strong)}}
.catchup .progress{height:6px;border-radius:3px;background:var(--card-2);
  margin:.9rem 0 .5rem;overflow:hidden;border:1px solid var(--border)}
.catchup .progress i{display:block;height:100%;width:0;border-radius:3px;
  background:linear-gradient(90deg,var(--warn),var(--accent));transition:width .5s ease}
.catchup .figures{display:flex;justify-content:space-between;gap:1rem;flex-wrap:wrap;
  font-family:var(--mono);font-size:.78rem;color:var(--soft);
  font-variant-numeric:tabular-nums}
.catchup p{margin:.7rem 0 0;font-size:.86rem;color:var(--soft)}
.sync-gauge{height:2px;background:var(--border)}
.sync-gauge i{display:block;height:100%;width:0;background:linear-gradient(90deg,var(--accent),var(--quantum));
  transition:width .4s ease}

/* ---- Body: rail + content ---------------------------------------------- */
.content{max-width:1180px;width:100%;margin:0 auto;padding:1.1rem 1rem 5.5rem;
  display:grid;gap:1.4rem;grid-template-columns:1fr;flex:1}
@media(min-width:900px){
  .content{grid-template-columns:var(--rail) 1fr;padding-bottom:2.5rem;gap:2rem}
}

/* Navigation: a bottom bar on a phone, a column on the left beyond that. */
nav.tabs{
  position:fixed;left:0;right:0;bottom:0;z-index:30;display:flex;
  background:color-mix(in srgb,var(--bg) 92%,transparent);
  backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);
  border-top:1px solid var(--border);padding:.3rem .3rem calc(.3rem + env(safe-area-inset-bottom));
}
nav.tabs button{
  flex:1;display:flex;flex-direction:column;align-items:center;gap:.15rem;
  background:none;border:none;color:var(--muted);font:inherit;font-size:.62rem;
  padding:.45rem .1rem;border-radius:10px;cursor:pointer;letter-spacing:.01em;min-width:0}
/* Eight tabs share a phone's width: the labels are a touch smaller there, so
   that "Channels" or its Japanese fits on one line. */
@media(min-width:420px){nav.tabs button{font-size:.68rem;padding:.45rem .2rem}}
nav.tabs button svg{width:1.25rem;height:1.25rem;stroke:currentColor;fill:none;
  stroke-width:1.7;stroke-linecap:round;stroke-linejoin:round}
nav.tabs button:hover{color:var(--soft)}
nav.tabs button.active{color:var(--accent)}
@media(min-width:900px){
  nav.tabs{position:sticky;top:4.6rem;align-self:start;flex-direction:column;
    background:none;backdrop-filter:none;-webkit-backdrop-filter:none;
    border:none;padding:0;gap:.15rem}
  nav.tabs button{flex-direction:row;justify-content:flex-start;gap:.7rem;
    font-size:.9rem;padding:.6rem .8rem;width:100%}
  nav.tabs button.active{background:var(--accent-bg);font-weight:600}
}

main{min-width:0}
section.view{animation:enter .18s ease}
@keyframes enter{from{opacity:0;transform:translateY(4px)}to{opacity:1;transform:none}}
@media(prefers-reduced-motion:reduce){section.view{animation:none}}

h2{font-size:.74rem;text-transform:uppercase;letter-spacing:.1em;color:var(--muted);
  font-weight:600;margin:1.8rem 0 .7rem}
h2:first-child{margin-top:0}
h3{font-size:.95rem;margin:0 0 .4rem;font-weight:600}
p{margin:0 0 .8rem}
.help{font-size:.82rem;color:var(--muted);margin:.35rem 0 0}

/* ---- Cards -------------------------------------------------------------- */
/* A reference or an address breaks anywhere rather than push the page
   sideways on a phone. */
.clip{overflow-wrap:anywhere;word-break:break-all}
.warn-line{color:var(--warn);font-weight:600}
.book-row{border-top:1px solid var(--border);padding:.75rem 0}
.book-row:first-child{border-top:0;padding-top:.2rem}
.book-row .buttons{margin-top:.3rem}
.book-row .clip{font-family:var(--mono);font-size:.82rem;word-break:break-all;color:var(--muted)}
.book-edit label{display:block;margin-top:.5rem}
.book-edit input{display:block;width:100%;margin-top:.25rem}
.card{background:var(--card);border:1px solid var(--border);border-radius:16px;
  padding:1.15rem 1.25rem;box-shadow:var(--shadow)}
.card+.card{margin-top:.8rem}

/* The balance: the only place where a gradient is allowed. */
.hero{background:var(--card);border:1px solid var(--border);border-radius:20px;
  padding:1.6rem 1.5rem;box-shadow:var(--shadow);position:relative;overflow:hidden}
.hero::after{content:"";position:absolute;inset:auto -30% -70% auto;width:70%;aspect-ratio:1;
  background:radial-gradient(circle,var(--accent-bg),transparent 70%);opacity:.7;pointer-events:none}
.hero .k{font-size:.7rem;text-transform:uppercase;letter-spacing:.11em;color:var(--muted);
  font-weight:600}
.big{font-family:var(--mono);font-size:clamp(2.2rem,9vw,3.4rem);line-height:1.02;
  letter-spacing:-.045em;font-variant-numeric:tabular-nums;display:inline-block;
  word-break:break-all;font-weight:600;
  background:linear-gradient(100deg,var(--text) 30%,var(--accent));
  -webkit-background-clip:text;background-clip:text;color:transparent}
/* The text gradient is painted on `.big`: a child left with
   `color:transparent` would have no background to clip and would vanish. The
   decimals therefore take back a solid color, explicitly. */
.cents{font-size:.52em;letter-spacing:-.02em;color:var(--muted);
  -webkit-text-fill-color:var(--muted)}
.unit{font-family:var(--mono);font-size:.78rem;color:var(--muted);margin-left:.5rem;
  letter-spacing:.08em;font-weight:600}
.hero .n{color:var(--soft);font-size:.86rem;margin-top:.5rem;position:relative;z-index:1}

.grid{display:grid;gap:.7rem;grid-template-columns:1fr}
@media(min-width:560px){.grid{grid-template-columns:repeat(auto-fit,minmax(196px,1fr))}}
.tile{background:var(--card);border:1px solid var(--border);border-radius:14px;
  padding:.85rem 1rem;box-shadow:var(--shadow)}
.tile .k{font-size:.66rem;text-transform:uppercase;letter-spacing:.09em;color:var(--muted);
  font-weight:600}
.tile .v{font-size:1.1rem;font-family:var(--mono);margin-top:.25rem;font-weight:600;
  font-variant-numeric:tabular-nums;word-break:break-all;letter-spacing:-.02em}
.tile .n{font-size:.75rem;color:var(--soft);margin-top:.3rem}
.tile.highlight{border-color:var(--accent);background:var(--card-2)}
.tile.highlight .v{color:var(--accent)}

/* ---- Mining ------------------------------------------------------------- */
.switch-row{display:flex;align-items:center;gap:1rem;flex-wrap:wrap}
.switch-row .title{flex:1;min-width:11rem}
.switch-row .title h3{margin:0}
.switch-row .title p{margin:.15rem 0 0;color:var(--muted);font-size:.83rem}
.switch{position:relative;width:3.4rem;height:1.95rem;border-radius:999px;flex:0 0 auto;
  border:1px solid var(--border-strong);background:var(--card-2);cursor:pointer;padding:0;
  transition:background .18s,border-color .18s}
.switch i{position:absolute;top:.22rem;left:.24rem;width:1.4rem;height:1.4rem;border-radius:50%;
  background:var(--muted);transition:transform .18s,background .18s}
.switch[aria-pressed="true"]{background:var(--accent);border-color:var(--accent)}
.switch[aria-pressed="true"] i{transform:translateX(1.42rem);background:#04120d}
.switch:disabled{opacity:.4;cursor:not-allowed}
.switch:focus-visible{outline:3px solid var(--accent-bg);outline-offset:2px}
@media(prefers-reduced-motion:reduce){.switch,.switch i{transition:none}}

/* --- The balance's quick actions ----------------------------------------- */
.quick{display:flex;gap:.7rem;margin-top:1.2rem;position:relative;z-index:1}
.quick button{flex:1;display:flex;align-items:center;justify-content:center;gap:.5rem;
  font:inherit;font-weight:600;font-size:.9rem;padding:.75rem 1rem;cursor:pointer;
  border-radius:12px;border:1.5px solid var(--border);background:var(--card-2);
  color:var(--text);transition:border-color .15s}
.quick button:hover{border-color:var(--accent)}
.quick button svg{width:1.1rem;height:1.1rem;stroke:var(--accent);fill:none;
  stroke-width:2;stroke-linecap:round;stroke-linejoin:round}
.quick button:focus-visible{outline:3px solid var(--accent-bg);outline-offset:2px}

/* --- The log of blocks found --------------------------------------------- */
.find{display:flex;align-items:center;gap:.85rem;padding:.7rem .9rem;
  border:1px solid var(--border);border-radius:12px;background:var(--card);
  box-shadow:var(--shadow)}
.find+.find{margin-top:.5rem}
.find .icon{width:2.1rem;height:2.1rem;border-radius:10px;flex:0 0 auto;
  display:grid;place-items:center;background:var(--accent-bg)}
.find .icon svg{width:1.15rem;height:1.15rem;stroke:var(--accent);fill:none;
  stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}
.find .what{flex:1;min-width:0}
.find .what a{color:var(--text);font-weight:600;text-decoration:none;
  border-bottom:1px solid var(--border-strong)}
.find .what a:hover{border-bottom-color:var(--accent);color:var(--accent)}
.find .what .when{font-size:.76rem;color:var(--muted);margin-top:.1rem}
.find .gain{font-family:var(--mono);font-weight:600;color:var(--accent);
  font-variant-numeric:tabular-nums;white-space:nowrap}
.find.fresh{animation:land .5s ease}
@keyframes land{from{opacity:0;transform:translateY(-6px)}to{opacity:1;transform:none}}
@media(prefers-reduced-motion:reduce){.find.fresh{animation:none}}

/* --- Activity: rows that read at a glance -------------------------------- */
td .dir{display:inline-grid;place-items:center;width:1.6rem;height:1.6rem;
  border-radius:8px;vertical-align:middle}
td .dir svg{width:.95rem;height:.95rem;fill:none;stroke-width:2;
  stroke-linecap:round;stroke-linejoin:round}
td .dir.in{background:var(--accent-bg)}td .dir.in svg{stroke:var(--accent)}
td .dir.out{background:var(--danger-bg)}td .dir.out svg{stroke:var(--danger)}
td .dir.mine{background:var(--quantum-bg)}td .dir.mine svg{stroke:var(--quantum)}
td.plus{color:var(--accent);font-weight:600}
td.minus{color:var(--danger);font-weight:600}

.rate{display:flex;align-items:baseline;gap:.4rem;margin-top:1rem}
.rate .n{font-family:var(--mono);font-size:2rem;font-weight:600;letter-spacing:-.04em;
  font-variant-numeric:tabular-nums;color:var(--accent)}
.rate .u{font-size:.8rem;color:var(--muted)}
.sparkline{width:100%;height:52px;margin-top:.5rem;display:block}
.sparkline path{fill:none;stroke:var(--accent);stroke-width:2;stroke-linejoin:round;stroke-linecap:round}
.sparkline .area{fill:var(--accent-bg);stroke:none}

/* ---- Addresses ---------------------------------------------------------- */
.address{background:var(--card);border:1px solid var(--border);border-radius:14px;
  padding:.8rem .95rem;display:flex;gap:.75rem;align-items:center;box-shadow:var(--shadow)}
.address+.address{margin-top:.55rem}
.address .txt{flex:1;min-width:0;font-family:var(--mono);font-size:.82rem;
  word-break:break-all;line-height:1.45}
.address .index{font-family:var(--mono);font-size:.68rem;color:var(--muted);
  border:1px solid var(--border);border-radius:7px;padding:.15rem .4rem;flex:0 0 auto}
.address.fresh{border-color:var(--accent);background:var(--card-2)}
/* The address to give, on its own: one unbroken line of text, so that a
   selection by hand copies it whole, without the spaces of a grouped display. */
#my-address .address{border-color:var(--accent);background:var(--card-2)}
#my-address .txt{font-size:.9rem;user-select:all}
#my-address .buttons{margin-top:.6rem;align-items:center}
/* An address book row has two levels: the name given by the owner, then the
   address itself. The name comes first because it is what the eye looks for
   — the address gets copied, not read. */
.address{flex-wrap:wrap}
.address .content{flex:1;min-width:0}
.address .name{font-family:var(--sans);font-size:.85rem;font-weight:600;color:var(--text);
  margin-bottom:.15rem}
.address .name.empty{font-weight:400;color:var(--muted);font-style:italic}
.address .edit{flex:0 0 100%;display:flex;gap:.5rem;margin-top:.5rem}
[hidden]{display:none !important}
.address .edit input{flex:1;font-family:var(--sans);font-size:.85rem}
/* The activity filters. Only one is active at a time, and the word carries
   the state: the color only repeats it, for those who cannot tell it apart. */
.filters{display:flex;flex-wrap:wrap;gap:.4rem;margin:.9rem 0}
.filters button.active{background:var(--accent-bg);color:var(--accent);
  border-color:var(--accent)}
.search-box{margin:1rem 0}
.search-box input[type=search]{width:100%;padding:.7rem .85rem;font:inherit;font-size:.9rem;
  color:var(--text);background:var(--card-2);border:1.5px solid var(--border);
  border-radius:11px;outline:none}
.search-box input[type=search]:focus{border-color:var(--accent)}

/* ---- Controls ----------------------------------------------------------- */
label{display:block;font-size:.8rem;font-weight:600;margin:1rem 0 .35rem;color:var(--soft)}
input[type=text],input[type=password],select{
  width:100%;padding:.7rem .85rem;font:inherit;font-family:var(--mono);font-size:.9rem;
  color:var(--text);background:var(--card-2);border:1.5px solid var(--border);
  border-radius:11px;outline:none}
input:focus,select:focus{border-color:var(--accent);box-shadow:0 0 0 3px var(--accent-bg)}
select:disabled{opacity:.6;cursor:not-allowed}
.buttons{display:flex;gap:.6rem;flex-wrap:wrap;margin-top:1rem}
.chunk{display:inline-block;margin-right:.35em}
button.action,button.secondary,button.flat{
  font:inherit;font-weight:600;font-size:.9rem;border-radius:11px;cursor:pointer;
  padding:.68rem 1.1rem;border:1.5px solid transparent;transition:filter .15s}
button.action{background:var(--accent);color:#04120d;border-color:var(--accent)}
button.action:hover:not(:disabled){filter:brightness(1.08)}
button.action:disabled{opacity:.45;cursor:not-allowed}
button.secondary{background:transparent;color:var(--soft);border-color:var(--border-strong)}
button.secondary:hover{color:var(--text);border-color:var(--muted)}
button.flat{background:var(--card-2);color:var(--soft);border-color:var(--border);
  padding:.42rem .7rem;font-size:.78rem}
button.flat:hover{color:var(--text)}
button:focus-visible{outline:3px solid var(--accent-bg);outline-offset:2px}
a.flat{color:var(--accent);text-decoration:none;border-bottom:1px solid var(--accent-bg)}
a.flat:hover{border-bottom-color:var(--accent)}

/* ---- Callouts ----------------------------------------------------------- */
.note,.warn{border-radius:14px;padding:.9rem 1.05rem;margin:1rem 0;font-size:.87rem}
.note{background:var(--card-2);border:1px solid var(--border);color:var(--soft)}
.warn{background:var(--warn-bg);border-left:3px solid var(--warn);color:var(--soft)}
.warn h3{color:var(--warn)}
.note h3{color:var(--text)}
.note p:last-child,.warn p:last-child{margin-bottom:0}

/* ---- Table -------------------------------------------------------------- */
.scroll{overflow-x:auto;border:1px solid var(--border);border-radius:14px;background:var(--card);
  box-shadow:var(--shadow)}
table{width:100%;border-collapse:collapse;font-size:.83rem}
th,td{text-align:left;padding:.6rem .8rem;border-bottom:1px solid var(--border);white-space:nowrap}
thead th{font-size:.66rem;text-transform:uppercase;letter-spacing:.08em;color:var(--muted);
  font-weight:600;background:var(--card-2)}
tbody tr:last-child td{border-bottom:none}
/* The reference column carries the full hash. It overrides the table's
   `nowrap`: sixty-four characters on a single line would push every other
   column off the screen, whereas here breaking at any character is harmless
   — a hash has neither words nor reading direction. */
td.ref{white-space:normal;word-break:break-all;max-width:23ch;font-size:.72rem;
  line-height:1.4}
td.ref .full{display:block;color:var(--soft)}
td.ref button.flat{margin-top:.3rem;padding:.2rem .5rem;font-size:.7rem}
/* The date over two lines, the maturity under its count: the history fits a
   laptop screen with its reference in view. */
td.when{white-space:normal;min-width:11ch;max-width:12ch}
td.conf{white-space:normal;min-width:6rem}
td.conf .badge{white-space:nowrap;display:inline-block}
#view-activity th,#view-activity td{padding-left:.55rem;padding-right:.55rem}
/* The same full hash in a tile, where the value font is large. */
.tile .full{display:block;font-family:var(--mono);font-size:.7rem;line-height:1.4;
  word-break:break-all;color:var(--soft)}
.tile button.flat{margin-top:.35rem;padding:.2rem .5rem;font-size:.7rem}
td{font-family:var(--mono);font-variant-numeric:tabular-nums}
.badge{display:inline-block;padding:.1rem .45rem;border-radius:6px;font-size:.7rem;
  font-weight:600;background:var(--accent-bg);color:var(--accent);font-family:var(--sans)}
.badge.pending{background:var(--warn-bg);color:var(--warn)}
.badge.gray{background:var(--card-2);color:var(--muted)}
/* The spinning disc of a transaction still in the mempool. It lives in the
   badge, takes the text color, and disappears with it as soon as a block
   confirms. A machine set to reduce animations will only see a still arc —
   the information is carried by the word, not by the motion. */
.spin-dot{display:inline-block;width:.62em;height:.62em;margin-right:.3em;
  vertical-align:-.05em;border:2px solid currentColor;border-right-color:transparent;
  border-radius:50%;animation:spinning .9s linear infinite}
@keyframes spinning{to{transform:rotate(360deg)}}
@media (prefers-reduced-motion: reduce){.spin-dot{animation:none}}

/* --- Channels: the first cell carries the peer, the state and the actions,
   so that on a phone they stay in view without scrolling the table
   sideways. */
td.peer .full{display:block}
td.peer .id{display:block;font-size:.72rem;color:var(--muted)}
td.peer .state{display:block;margin-top:.3rem}
td.peer .row-actions{display:flex;gap:.35rem;margin-top:.35rem}
td.peer .row-actions button.flat{padding:.2rem .55rem;font-size:.72rem}
/* Contacts: the words two people read aloud, large enough to read on a
   phone held at arm's length during a call; the tick that a payment to an
   unverified peer asks for. */
#verify-panel .card{border:1.5px solid var(--quantum)}
ol.words{display:flex;flex-wrap:wrap;gap:.5rem;padding:0;margin:1rem 0;list-style:none;
  counter-reset:w}
ol.words li{counter-increment:w;font-family:var(--mono);font-size:1.15rem;font-weight:600;
  background:var(--quantum-bg);color:var(--text);border-radius:10px;padding:.45rem .75rem}
ol.words li::before{content:counter(w) ". ";color:var(--muted);font-size:.8rem}
label.assume{display:flex;align-items:center;gap:.55rem;margin:.8rem 0 0;color:var(--text)}
label.assume input{width:1.1rem;height:1.1rem;accent-color:var(--accent)}
ul.names{list-style:none;padding:0;margin:.5rem 0}
ul.names li{padding:.3rem 0;border-bottom:1px solid var(--border)}
ul.names li:last-child{border-bottom:none}
/* --- Private channel: the tab a newcomer must understand at a glance.
   Three steps, then each person in a list, and the channel with the one
   chosen. */
.lede{margin:-.2rem 0 1rem;color:var(--soft);font-size:.95rem}
ol.steps{list-style:none;padding:0;margin:0 0 1rem;display:grid;gap:.6rem;grid-template-columns:1fr}
@media(min-width:640px){ol.steps{grid-template-columns:repeat(3,minmax(0,1fr))}}
ol.steps li{display:flex;align-items:center;gap:.7rem;background:var(--card);
  border:1px solid var(--border);border-radius:14px;padding:.75rem .9rem;font-size:.88rem;color:var(--text)}
ol.steps b{flex:0 0 auto;width:1.9rem;height:1.9rem;border-radius:50%;display:grid;place-items:center;
  background:var(--accent);color:#04120d;font-family:var(--mono);font-size:.85rem}
#find-card label{margin-top:0}
.find-row{display:flex;gap:.6rem;flex-wrap:wrap}
.find-row input{flex:1 1 9rem;width:auto;min-width:0}
.find-row button{flex:0 0 auto}
.found{display:flex;align-items:center;gap:.8rem;flex-wrap:wrap;margin-top:1rem;
  background:var(--card-2);border:1px solid var(--border);border-radius:14px;padding:.8rem .9rem}
.found .who{flex:1 1 12rem;min-width:0}
.found .who b{display:block;font-size:1rem}
.found .who span{display:block;font-size:.8rem;color:var(--muted)}
.found label{margin:.2rem 0 .3rem}
/* --- Private channel: the names on top, the three steps, then the
   contacts on the left and, on the right, the channel with the one chosen.
   On a phone the two columns stack, list first. */
#names-card{margin-bottom:1rem}
#names-card h2{margin:0 0 .3rem}
#names-card #name-lede{margin:0}
.slots{display:flex;flex-wrap:wrap;gap:.6rem;margin:.8rem 0 0}
.slot{display:flex;align-items:center;gap:.6rem;flex:1 1 13rem;min-width:0;padding:.55rem .55rem .55rem .85rem;
  border-radius:12px;border:1px solid var(--border);background:var(--card-2)}
.slot b{font-family:var(--mono);font-size:.98rem;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;flex:1;min-width:0}
button.slot-add{flex:1 1 13rem;min-height:2.9rem;border:1.5px dashed var(--border-strong);background:transparent;
  color:var(--soft);border-radius:12px;font:inherit;font-weight:600;font-size:.88rem;cursor:pointer}
button.slot-add:hover{border-color:var(--accent);color:var(--accent)}
button.slot-add.first{border-style:solid;border-color:var(--accent);color:var(--accent);background:var(--accent-bg)}
#name-form{margin-top:.4rem}
ol.steps li[aria-current="step"]{border-color:var(--accent);box-shadow:0 0 0 3px var(--accent-bg)}
ol.steps li:not(.done):not([aria-current]) b{background:var(--card-2);color:var(--muted);border:1px solid var(--border)}
ol.steps li.done b{background:var(--accent-bg);color:var(--accent);font-size:0}
ol.steps li.done b::before{content:"✓";font-size:.9rem;font-family:var(--sans)}
.duo{display:grid;gap:1rem;grid-template-columns:minmax(0,1fr);align-items:start}
@media(min-width:1000px){.duo{grid-template-columns:minmax(0,5fr) minmax(0,7fr)}}
.duo-side{display:flex;flex-direction:column;gap:1rem;min-width:0}
.duo .card+.card{margin-top:0}
.duo-side details.fold{margin:0}
#contacts-card{padding:0;overflow:hidden}
#contacts-card h2{margin:0;padding:1rem 1.15rem .75rem}
#contact-rows>p.help{margin:0;padding:.2rem 1.15rem 1rem}
button.contact{display:flex;flex-direction:column;gap:.5rem;width:100%;padding:.85rem 1.15rem;text-align:left;
  background:transparent;border:0;border-top:1px solid var(--border);cursor:pointer;color:var(--text);font:inherit}
button.contact:hover{background:var(--card-2)}
button.contact.on{background:var(--accent-bg)}
button.contact .line{display:flex;justify-content:space-between;align-items:center;gap:.6rem;min-width:0}
button.contact .line b{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0}
button.contact .amount{font-family:var(--mono);font-size:.85rem;font-weight:700;color:var(--accent);white-space:nowrap}
button.contact .muted{font-size:.8rem;color:var(--soft);white-space:nowrap}
.gauge{display:block;height:6px;border-radius:3px;overflow:hidden;background:var(--border-strong)}
.gauge i{display:block;height:100%;background:var(--accent)}
#channel-panel{display:flex;flex-direction:column;gap:1rem;min-width:0}
#channel-panel.live{border:1.5px solid var(--accent)}
#channel-panel h2{margin:0}
#channel-panel h2.ok{color:var(--accent)}
#channel-panel h2.quantum{color:var(--quantum)}
#channel-panel h2.warning{color:var(--warn)}
#channel-panel p{margin:0}
#channel-panel .note,#channel-panel .warn{margin:0}
#channel-panel .warn p+p,#channel-panel .note p+p{margin-top:.6rem}
#channel-panel .buttons{margin-top:0}
#channel-panel form .buttons{margin-top:1rem}
#channel-panel .buttons.other{align-items:center;margin-top:.5rem}
#channel-note:empty,#channel-action:empty,#panel-history:empty,#panel-foot:empty{display:none}
#channel-action,#panel-foot{display:flex;flex-direction:column;gap:.8rem}
#channel-action:not(:empty){border-top:1px solid var(--border);padding-top:1rem}
#panel-foot{border-top:1px solid var(--border);padding-top:1rem}
#panel-body{display:flex;flex-direction:column;gap:.9rem}
.panel-head{display:flex;justify-content:space-between;align-items:flex-start;gap:.6rem;flex-wrap:wrap}
.panel-head .who{display:block;font-size:1.2rem;font-weight:700;margin-top:.15rem}
.panel-head .sub{font-size:.85rem;color:var(--muted);font-weight:400;margin-left:.45rem;font-family:var(--mono)}
.panel-head .marks{display:flex;gap:.35rem;flex-wrap:wrap;align-items:center}
.tiles3{display:grid;gap:.6rem;grid-template-columns:repeat(2,minmax(0,1fr))}
.tiles3 .t:first-child{grid-column:1/-1}
@media(min-width:560px){.tiles3{grid-template-columns:repeat(3,minmax(0,1fr))}.tiles3 .t:first-child{grid-column:auto}}
.tiles3 .t{background:var(--card-2);border:1px solid var(--border);border-radius:12px;padding:.7rem .85rem;min-width:0}
.tiles3 .t.mine{background:var(--accent-bg);border-color:transparent}
.tiles3 .k{font-size:.75rem;color:var(--soft)}
.tiles3 .v{font-family:var(--mono);font-size:1.3rem;font-weight:700;overflow-wrap:anywhere}
.tiles3 .t.mine .v{color:var(--accent)}
.segments{display:grid;grid-template-columns:repeat(6,minmax(0,1fr));gap:4px}
.segments i{height:8px;border-radius:4px;background:var(--border)}
.segments i.on{background:var(--warn)}
.segments.open i.on{background:var(--accent)}
#panel-history h3{margin:0 0 .3rem;font-size:.9rem}
ul.history{list-style:none;margin:0;padding:0}
ul.history li{display:flex;justify-content:space-between;align-items:baseline;gap:.8rem;padding:.5rem 0;
  border-top:1px solid var(--border);font-size:.86rem;color:var(--soft)}
ul.history li .v{font-family:var(--mono);font-weight:600;color:var(--text);white-space:nowrap}
ul.history li .v.plus{color:var(--accent)}
#channel-archive{padding:0;overflow:hidden;margin-top:1rem}
#channel-archive h2.archive-head{margin:0}
#archive-toggle{display:flex;align-items:center;gap:.6rem;width:100%;padding:1rem 1.15rem;background:none;border:0;
  font:inherit;color:var(--text);cursor:pointer;text-transform:none;letter-spacing:0;font-size:.95rem;font-weight:600;text-align:left}
#archive-toggle svg{width:1.15rem;height:1.15rem;flex:0 0 auto;stroke:var(--accent);fill:none;stroke-width:2.2;
  stroke-linecap:round;stroke-linejoin:round;transition:transform .15s ease}
#archive-toggle[aria-expanded="true"] svg{transform:rotate(90deg)}
@media(prefers-reduced-motion:reduce){#archive-toggle svg{transition:none}}
#archive-body{padding:0 1.15rem 1.15rem;border-top:1px solid var(--border)}
.archive-filters{display:flex;gap:.8rem;flex-wrap:wrap;align-items:flex-end;margin:1rem 0}
.archive-filters label{display:flex;flex-direction:column;gap:.3rem;margin:0;font-size:.78rem}
.archive-filters select{min-width:9rem;width:auto;font-family:var(--sans)}
th.num{text-align:right}
td.num{text-align:right}
td.back{color:var(--accent);font-weight:600}
#channel-all{margin-top:1rem}
nav.tabs .long{display:none}
@media(min-width:900px){nav.tabs .long{display:inline}nav.tabs .short{display:none}}
/* The words two people read aloud, on top of whatever tab is shown: the
   other person is on the phone, and a panel at the top of a page scrolled
   away was missed. */
#verify-panel{position:fixed;z-index:40;right:.8rem;left:.8rem;
  bottom:calc(5.2rem + env(safe-area-inset-bottom));max-height:65vh;overflow:auto;border-radius:16px;box-shadow:0 12px 40px rgba(0,0,0,.25)}
#verify-panel .card{margin-bottom:.6rem}
#verify-panel .card:last-child{margin-bottom:0}
@media(min-width:640px){#verify-panel{left:auto;width:min(30rem,calc(100vw - 1.6rem))}}
@media(min-width:900px){#verify-panel{bottom:1.2rem;max-height:75vh}}
/* A reference: its beginning and end, readable; the whole is copied. */
td.ref .short{display:block;white-space:nowrap;color:var(--soft)}
/* On a payment, the change coming back is the wallet's own money: shown,
   but not as money received. */
td .change{color:var(--muted);font-size:.75rem}

details.fold{background:var(--card-2);border:1px solid var(--border);border-radius:14px;
  padding:.85rem 1.05rem;margin:1rem 0;font-size:.87rem;color:var(--soft)}
details.fold summary{cursor:pointer;font-weight:600;color:var(--text);
  list-style-position:inside}
details.fold summary:hover{color:var(--accent)}
details.fold[open] summary{margin-bottom:.5rem}
details.fold p{margin:0 0 .6rem}
details.fold p:last-child{margin-bottom:0}

.recap{background:var(--card-2);border:1px solid var(--border);border-radius:14px;
  padding:1rem;font-family:var(--mono);font-size:.85rem;word-break:break-all}
/* A line of a confirmation: the label, then the value it confirms. */
.recap .l{display:flex;flex-wrap:wrap;justify-content:space-between;gap:.15rem 1rem;
  padding:.2rem 0}
.recap .l .k{font-family:var(--sans);color:var(--muted);word-break:normal}
.recap .l .v{text-align:right;margin-left:auto}
.recap .warn-line .v{font-family:var(--sans);text-align:left;word-break:normal;overflow-wrap:anywhere}
.recap .l.total{border-top:1px solid var(--border);margin-top:.3rem;padding-top:.5rem;font-weight:600}
footer{margin-top:2.4rem;padding-top:1rem;border-top:1px solid var(--border);
  color:var(--muted);font-size:.76rem}
code{background:var(--quantum-bg);color:var(--quantum);padding:.12em .38em;border-radius:5px;
  font-size:.85em;font-family:var(--mono)}
.err{color:var(--danger)}
.ok{color:var(--accent)}

/* --- Language choice -----------------------------------------------------
   Three flags in the header. One click is enough: the page translates in
   place, without reloading and without a round trip to the node. */
.languages{display:flex;gap:.25rem;align-items:center;margin-left:.75rem}
.languages button{background:transparent;border:1px solid transparent;border-radius:.4rem;
  cursor:pointer;font-size:1.05rem;line-height:1;padding:.22rem .3rem;opacity:.5;
  transition:opacity .15s,border-color .15s,background .15s}
.languages button:hover{opacity:.9;background:rgba(255,255,255,.07)}
.languages button[aria-pressed="true"]{opacity:1;border-color:rgba(255,255,255,.28);
  background:rgba(255,255,255,.10)}
.languages button:focus-visible{outline:2px solid #4ade80;outline-offset:1px}
/* ---- Simple mode (wallet V1) -------------------------------------------
   The page opens on what nine people out of ten come for: mine, see what
   they have, receive, send. Every other function stays in the full mode,
   unchanged, one click away. */
body.mode-simple nav.tabs{display:none}
body.mode-simple section.view{display:none}
body.mode-simple .content{grid-template-columns:1fr}
body.mode-full #simple{display:none}
.v-tag{margin-left:.35rem;font-family:var(--mono);font-size:.66rem;font-weight:700;
  color:var(--bg);background:var(--accent-bright);padding:.18rem .4rem;border-radius:5px}
.modes{display:flex;border:1px solid var(--border-strong);border-radius:10px;padding:3px;gap:2px}
.modes button{border:0;background:none;color:var(--soft);font:inherit;font-size:.78rem;
  font-weight:600;padding:0 .75rem;border-radius:7px;cursor:pointer;min-height:2.75rem}
.modes button[aria-pressed="true"]{background:var(--text);color:var(--bg)}
.modes button:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.simple{display:flex;flex-direction:column;gap:1.1rem}
.s-banner{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:.7rem;
  background:var(--card);border:1px solid var(--border);border-radius:16px;padding:.7rem 1rem;
  font-size:.88rem;color:var(--soft)}
.s-banner span{display:flex;align-items:center;gap:.6rem}
.s-banner svg{width:1.2rem;height:1.2rem;stroke:var(--accent);fill:none;stroke-width:2;
  stroke-linejoin:round;stroke-linecap:round;flex:0 0 auto}
.s-ghost{min-height:2.75rem;padding:0 .9rem;border:1px solid var(--border-strong);border-radius:10px;
  background:none;color:var(--accent);font:inherit;font-size:.84rem;font-weight:600;cursor:pointer}
.s-row{display:flex;flex-wrap:wrap;gap:1.1rem}
.s-mine{flex:1 1 560px;min-width:0;background:var(--card-2);border:1px solid var(--border);
  border-radius:24px;padding:1.6rem;display:flex;flex-wrap:wrap;align-items:center;gap:1.6rem}
.s-mine-col{display:flex;flex-direction:column;align-items:center;gap:.6rem;flex:0 0 auto;margin:0 auto}
.s-logo{width:15rem;height:15rem;border:0;padding:0;border-radius:50%;background:none;cursor:pointer}
.s-logo svg{width:100%;height:100%;display:block}
.s-logo .hot{opacity:0;stroke:var(--accent);stroke-width:3.4;stroke-linecap:round;fill:none;
  transform-origin:170px 170px}
.s-logo[aria-pressed="true"] .hot{opacity:1;animation:turn 6s linear infinite}
.s-logo:disabled{opacity:.5;cursor:not-allowed}
.s-logo:focus-visible{outline:3px solid var(--accent);outline-offset:4px}
@media(prefers-reduced-motion:reduce){.s-logo[aria-pressed="true"] .hot{animation:none}}
.s-hint{font-size:.88rem;font-weight:600;color:var(--muted);text-align:center}
.s-logo[aria-pressed="true"]+.s-hint{color:var(--accent)}
.s-mine-text{flex:1 1 240px;min-width:0;display:flex;flex-direction:column;gap:.8rem}
.s-title{font-size:1.75rem;font-weight:600;line-height:1.15;letter-spacing:-.02em;margin:0;color:var(--text)}
.s-line{font-family:var(--mono);font-size:.86rem;color:var(--muted);margin:0}
.s-line.on{color:var(--accent)}
.s-stats{display:flex;flex-wrap:wrap;gap:.6rem}
.s-stats div{flex:1 1 9rem;background:var(--card);border:1px solid var(--border);border-radius:14px;
  padding:.8rem 1rem;display:flex;flex-direction:column;gap:.2rem}
.s-stats b{font-family:var(--mono);font-size:1.2rem;font-weight:600}
.s-stats b.gain{color:var(--accent)}
.s-stats span{font-size:.78rem;color:var(--muted)}
.s-balance{flex:1 1 320px;min-width:0;background:#ddf5e7;color:#07140c;border-radius:24px;padding:1.6rem;
  display:flex;flex-direction:column;justify-content:space-between;gap:1.2rem}
.s-k{font-family:var(--mono);font-size:.72rem;letter-spacing:.12em;text-transform:uppercase;color:#3d5a4a}
.s-big{font-size:clamp(2.4rem,7vw,3.6rem);font-weight:600;letter-spacing:-.045em;line-height:1;
  margin:.5rem 0 .45rem;font-variant-numeric:tabular-nums;overflow-wrap:anywhere}
.s-big .s-cents{color:#4e6b5c}
.s-big .s-unit{font-family:var(--mono);font-size:.95rem;letter-spacing:0;color:#0b6b3a;margin-left:.4rem}
.s-sub{font-size:.88rem;color:#2f4a3b}
.s-actions{display:flex;flex-direction:column;gap:.6rem}
.s-actions button{min-height:3.4rem;border-radius:16px;font:inherit;font-size:1.02rem;font-weight:600;
  cursor:pointer;display:flex;align-items:center;justify-content:center;gap:.6rem}
.s-actions svg{width:1.2rem;height:1.2rem;fill:none;stroke-width:2;stroke-linecap:round;stroke:currentColor}
.s-dark{border:0;background:#07140c;color:#e8f1ec}
.s-dark svg{stroke:#4bf29a}
.s-outline{border:2px solid #07140c;background:none;color:#07140c}
.s-actions button:focus-visible{outline:3px solid #07140c;outline-offset:3px}
.s-recent{background:var(--card);border:1px solid var(--border);border-radius:22px;padding:1.1rem 1.4rem}
.s-recent-head{display:flex;align-items:center;justify-content:space-between;gap:.8rem;padding-bottom:.4rem}
.s-recent-head h3{margin:0;font-size:1.05rem}
.s-link{border:0;background:none;color:var(--accent);font:inherit;font-weight:600;font-size:.88rem;
  cursor:pointer;min-height:2.75rem;padding:0 .3rem}
.s-move{display:flex;align-items:center;gap:.85rem;padding:.7rem 0;border-top:1px solid var(--border)}
.s-move .ic{width:2.3rem;height:2.3rem;border-radius:11px;background:var(--accent-bg);display:grid;
  place-items:center;flex:0 0 auto}
.s-move .ic svg{width:1.05rem;height:1.05rem;stroke:var(--accent);fill:none;stroke-width:2;
  stroke-linejoin:round;stroke-linecap:round}
.s-move .what{flex:1;min-width:0;display:flex;flex-direction:column}
.s-move .what b{font-weight:500}
.s-move .what span{font-size:.8rem;color:var(--muted)}
.s-move .amt{font-family:var(--mono);font-weight:600;color:var(--accent);white-space:nowrap}
.s-move .amt.out{color:var(--text)}
.s-foot{font-family:var(--mono);font-size:.74rem;color:var(--muted);margin:0}
/* The four screens of the simple mode. On a phone the bar sits at the bottom,
   under the thumb; from 700 px it moves to the top, as a row of tabs. */
.s-nav{position:fixed;left:.6rem;right:.6rem;bottom:calc(.6rem + env(safe-area-inset-bottom, 0px));
  z-index:30;display:flex;gap:.3rem;background:var(--card);border:1px solid var(--border-strong);
  border-radius:18px;padding:.3rem;box-shadow:0 10px 34px rgba(0,0,0,.55)}
.s-nav button{flex:1 1 0;min-width:0;display:flex;flex-direction:column;align-items:center;
  justify-content:center;gap:.18rem;min-height:3.3rem;border:0;border-radius:13px;background:none;
  color:var(--soft);font:inherit;font-size:.72rem;font-weight:600;cursor:pointer}
.s-nav button[aria-current="page"]{background:var(--accent-bg);color:var(--accent)}
.s-nav svg{width:1.2rem;height:1.2rem;fill:none;stroke:currentColor;stroke-width:2;
  stroke-linecap:round;stroke-linejoin:round;flex:0 0 auto}
.s-nav button:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
body.mode-simple main{padding-bottom:5.6rem}
@media(min-width:700px){
  .s-nav{position:static;z-index:auto;box-shadow:none;border-color:var(--border)}
  .s-nav button{flex-direction:row;gap:.5rem;min-height:2.9rem;font-size:.9rem}
  body.mode-simple main{padding-bottom:0}
}
.s-screen{display:flex;flex-direction:column;gap:1.1rem}
.s-screen[hidden]{display:none}
.simple .s-h{font-size:1.6rem;font-weight:600;letter-spacing:-.02em;text-transform:none;
  color:var(--text);margin:.2rem 0 0}
.s-h3{margin:0 0 .8rem;font-size:1.15rem}
.s-card{background:var(--card);border:1px solid var(--border);border-radius:22px;padding:1.3rem 1.4rem}
.s-card > label:first-child,.s-card > div:first-child + label{margin-top:0}
.s-k2{font-size:.8rem;font-weight:600;color:var(--soft);margin:1rem 0 .4rem}
.s-card > .s-k2:first-child,#s-contacts-zone .s-k2{margin-top:0}
#s-contacts-zone{margin-bottom:1rem}
.s-chips{display:flex;flex-wrap:wrap;gap:.45rem}
.s-chip{min-height:2.75rem;padding:0 1rem;border:1px solid var(--border-strong);border-radius:999px;
  background:var(--card-2);color:var(--text);font:inherit;font-size:.88rem;font-weight:600;cursor:pointer}
.s-chip[aria-pressed="true"]{border-color:var(--accent);color:var(--accent);background:var(--accent-bg)}
.s-chip:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.s-who{font-size:.88rem;color:var(--accent);margin-top:.4rem}
.s-who[hidden]{display:none}
.s-seg{display:flex;flex-wrap:wrap;gap:.4rem}
.s-seg button{flex:1 1 0;min-width:5.5rem;min-height:2.9rem;border:1px solid var(--border-strong);
  border-radius:12px;background:none;color:var(--soft);font:inherit;font-size:.9rem;font-weight:600;cursor:pointer}
.s-seg button[aria-pressed="true"]{border-color:var(--accent);background:var(--accent-bg);color:var(--accent)}
.s-seg button:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.s-go{min-height:3.2rem;width:100%;margin-top:1.3rem;border:0;border-radius:14px;background:var(--accent);
  color:#04110a;font:inherit;font-size:1rem;font-weight:700;cursor:pointer}
.s-go:disabled{opacity:.55;cursor:not-allowed}
.s-go:focus-visible{outline:3px solid var(--accent-bright);outline-offset:3px}
.s-two{display:flex;flex-wrap:wrap;gap:.6rem;align-items:center}
.s-two > button{flex:1 1 10rem}
.s-two > .s-go{margin-top:0}
.s-two > .s-link{flex:0 1 auto}
#s-confirm .recap{margin:1rem 0}
#s-confirm{scroll-margin-top:9.5rem}
#s-confirm .s-h3:focus{outline:none}
.s-recv{display:flex;flex-wrap:wrap;gap:1.4rem;align-items:center}
.s-qr{flex:0 0 auto;width:min(15rem,72vw);aspect-ratio:1;margin:0 auto;border-radius:16px;
  overflow:hidden;background:#f4fbf7}
.s-qr svg{display:block;width:100%;height:100%}
.s-recv-text{flex:1 1 260px;min-width:0;display:flex;flex-direction:column;gap:.75rem}
.s-recv-text h3,.s-recv-text p{margin:0}
.s-addr{font-family:var(--mono);font-size:1.02rem;line-height:1.75;color:var(--text);overflow-wrap:anywhere}
.s-list{padding-top:.4rem;padding-bottom:.4rem}
.s-list .s-move:first-child{border-top:0}
.s-ext{display:grid;place-items:center;width:2.75rem;height:2.75rem;flex:0 0 auto;color:var(--muted);
  border-radius:10px;border:0}
.s-ext svg{width:1rem;height:1rem;fill:none;stroke:currentColor;stroke-width:2;stroke-linecap:round;
  stroke-linejoin:round}
.s-ext:hover,.s-ext:focus-visible{color:var(--accent);outline:2px solid var(--accent-bg)}
/* ---- A payment kept waiting while the network is full ------------------
   One dialog for both modes, over everything else: at the bottom of the
   screen on a phone, where the thumb is, and in the middle beyond that. Its
   buttons are at least 44 pixels high, and neither is chosen in advance. */
.hold-veil{position:fixed;inset:0;z-index:60;background:rgba(3,6,5,.8);display:flex;
  align-items:flex-end;justify-content:center;padding:.6rem;
  padding-bottom:calc(.6rem + env(safe-area-inset-bottom, 0px))}
@media(min-width:560px){.hold-veil{align-items:center;padding:1.2rem}}
body.hold-open{overflow:hidden}
/* The bar stays above the veil while the dialog is open: the language can be
   changed there, and the sentence follows; a change of mode is a no. The
   veil starts under it (its top is set by the script, from the bar). */
body.hold-open header{z-index:61}
.hold-box{position:relative;width:100%;max-width:35rem;max-height:100%;overflow:auto;
  background:var(--card);border:1.5px solid var(--warn);border-radius:22px;padding:1.25rem 1.25rem 1.15rem;
  box-shadow:0 24px 60px rgba(0,0,0,.65)}
.hold-box:focus{outline:none}
.hold-box:focus-visible{box-shadow:0 0 0 3px var(--warn-bg),0 24px 60px rgba(0,0,0,.65)}
.hold-title{color:var(--warn);font-size:1.2rem;margin:0 3rem .7rem 0}
.hold-question{color:var(--text);font-size:.98rem;line-height:1.6;margin:0 0 1rem;overflow-wrap:anywhere}
.hold-box .recap{margin:0 0 .2rem}
.hold-box label{margin-top:1rem}
#hold-fee-note:not(:empty){color:var(--danger)}
#hold-error .warn{margin:.8rem 0 0}
/* The two answers stay in view at the bottom of the dialog when its figures
   are taller than the screen (several recipients, a phone held sideways). */
.hold-buttons{display:flex;flex-wrap:wrap;gap:.6rem;position:sticky;bottom:0;z-index:1;
  margin:1.1rem -1.25rem -1.15rem;padding:.8rem 1.25rem 1.15rem;background:var(--card);
  border-top:1px solid var(--border)}
.hold-buttons button{flex:1 1 12rem;min-height:2.9rem;margin-top:0}
.hold-x{position:absolute;top:.75rem;right:.75rem;width:2.75rem;height:2.75rem;display:grid;place-items:center;
  border:1px solid var(--border-strong);border-radius:12px;background:none;color:var(--soft);cursor:pointer;padding:0}
.hold-x svg{width:1.1rem;height:1.1rem;fill:none;stroke:currentColor;stroke-width:2.2;stroke-linecap:round}
.hold-x:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
/* The list of payments waiting to leave, the same in both modes. */
.held-row{display:flex;flex-direction:column;gap:.4rem;padding:.8rem 0;border-top:1px solid var(--border)}
.held-row:first-child{border-top:0;padding-top:.2rem}
.held-row:last-child{padding-bottom:.2rem}
.held-top{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:baseline;gap:.3rem 1rem}
.held-who{font-family:var(--mono);font-size:.84rem;color:var(--text);min-width:0;overflow-wrap:anywhere}
.held-who b{font-family:var(--sans);font-size:.98rem;font-weight:600}
.held-amt{font-family:var(--mono);font-weight:600;white-space:nowrap;margin-left:auto}
.held-fee{font-size:.82rem;color:var(--muted)}
.held-state{display:flex;flex-wrap:wrap;align-items:center;gap:.5rem .8rem}
.held-state p{margin:0}
.held-expired{color:var(--warn)}
.held-kept p{margin:0}
.held-kept p+p{margin-top:.7rem}
</style>
</head>
<body class="mode-simple">
<svg width="0" height="0" style="position:absolute" aria-hidden="true" focusable="false"><defs>
<symbol id="q21-logo" viewBox="0 0 340 340">
<circle cx="170" cy="170" r="168" fill="#080C0A" stroke="#1C2A22" stroke-width="2"/>
<path d="M170 34L170 18M180.7 34.4L181.9 18.5M191.3 35.7L193.8 19.9M201.7 37.8L205.5 22.2M212 40.7L217 25.4M222 44.4L228.2 29.6M231.7 48.8L239 34.6M241.1 54L249.4 40.4M249.9 60L259.3 47M258.3 66.6L268.7 54.4M266.2 73.8L277.5 62.5M273.4 81.7L285.6 71.3M280 90.1L293 80.7M286 98.9L299.6 90.6M291.2 108.3L305.4 101M295.6 118L310.4 111.8M299.3 128L314.6 123M302.2 138.3L317.8 134.5M304.3 148.7L320.1 146.2M305.6 159.3L321.5 158.1M306 170L322 170M305.6 180.7L321.5 181.9M304.3 191.3L320.1 193.8M302.2 201.7L317.8 205.5M299.3 212L314.6 217M295.6 222L310.4 228.2M291.2 231.7L305.4 239M286 241.1L299.6 249.4M280 249.9L293 259.3M273.4 258.3L285.6 268.7M266.2 266.2L277.5 277.5M258.3 273.4L268.7 285.6M249.9 280L259.3 293M241.1 286L249.4 299.6M231.7 291.2L239 305.4M222 295.6L228.2 310.4M212 299.3L217 314.6M201.7 302.2L205.5 317.8M191.3 304.3L193.8 320.1M180.7 305.6L181.9 321.5M170 306L170 322M159.3 305.6L158.1 321.5M148.7 304.3L146.2 320.1M138.3 302.2L134.5 317.8M128 299.3L123 314.6M118 295.6L111.8 310.4M108.3 291.2L101 305.4M98.9 286L90.6 299.6M90.1 280L80.7 293M81.7 273.4L71.3 285.6M73.8 266.2L62.5 277.5M66.6 258.3L54.4 268.7M60 249.9L47 259.3M54 241.1L40.4 249.4M48.8 231.7L34.6 239M44.4 222L29.6 228.2M40.7 212L25.4 217M37.8 201.7L22.2 205.5M35.7 191.3L19.9 193.8M34.4 180.7L18.5 181.9M34 170L18 170M34.4 159.3L18.5 158.1M35.7 148.7L19.9 146.2M37.8 138.3L22.2 134.5M40.7 128L25.4 123M44.4 118L29.6 111.8M48.8 108.3L34.6 101M54 98.9L40.4 90.6M60 90.1L47 80.7M66.6 81.7L54.4 71.3M73.8 73.8L62.5 62.5M81.7 66.6L71.3 54.4M90.1 60L80.7 47M98.9 54L90.6 40.4M108.3 48.8L101 34.6M118 44.4L111.8 29.6M128 40.7L123 25.4M138.3 37.8L134.5 22.2M148.7 35.7L146.2 19.9M159.3 34.4L158.1 18.5" stroke="#22342A" stroke-width="3" stroke-linecap="round" fill="none"/>
<circle cx="170" cy="170" r="118" fill="#08110C" stroke="#4BF29A" stroke-width="2"/>
<path d="M170 170L204 189M170 170L136 189M136 189L170 208M136 189L102 208M102 208L136 227M204 189L238 208M204 189L170 208M170 208L204 227M170 208L136 227M136 227L170 246M238 208L204 227M204 227L170 246" stroke="#4BF29A" stroke-width="1" stroke-opacity=".25" fill="none"/>
<path d="M170 170L170 134M136 189L136 153M102 208L102 172M204 189L204 153M170 208L170 172M136 227L136 191M238 208L238 172M204 227L204 191M170 246L170 210M170 134L170 98M136 153L136 117M102 172L102 136M204 153L204 117M170 172L170 136M136 191L136 155M238 172L238 136M204 191L204 155M170 210L170 174" stroke="#4BF29A" stroke-width="1" stroke-opacity=".2" fill="none"/>
<path d="M170 134L204 153M170 134L136 153M136 153L170 172M136 153L102 172M102 172L136 191M204 153L238 172M204 153L170 172M170 172L204 191M170 172L136 191M136 191L170 210M238 172L204 191M204 191L170 210" stroke="#4BF29A" stroke-width="1" stroke-opacity=".4" fill="none"/>
<path d="M170 98L204 117M170 98L136 117M136 117L170 136M136 117L102 136M102 136L136 155M204 117L238 136M204 117L170 136M170 136L204 155M170 136L136 155M136 155L170 174M238 136L204 155M204 155L170 174" stroke="#4BF29A" stroke-width="1.3" stroke-opacity=".7" fill="none"/>
<path d="M168.2 170a1.8 1.8 0 1 0 3.6 0a1.8 1.8 0 1 0 -3.6 0M134.2 189a1.8 1.8 0 1 0 3.6 0a1.8 1.8 0 1 0 -3.6 0M100.2 208a1.8 1.8 0 1 0 3.6 0a1.8 1.8 0 1 0 -3.6 0M202.2 189a1.8 1.8 0 1 0 3.6 0a1.8 1.8 0 1 0 -3.6 0M168.2 208a1.8 1.8 0 1 0 3.6 0a1.8 1.8 0 1 0 -3.6 0M134.2 227a1.8 1.8 0 1 0 3.6 0a1.8 1.8 0 1 0 -3.6 0M236.2 208a1.8 1.8 0 1 0 3.6 0a1.8 1.8 0 1 0 -3.6 0M202.2 227a1.8 1.8 0 1 0 3.6 0a1.8 1.8 0 1 0 -3.6 0M168.2 246a1.8 1.8 0 1 0 3.6 0a1.8 1.8 0 1 0 -3.6 0" fill="#4BF29A" fill-opacity=".45"/>
<path d="M167.3 134a2.7 2.7 0 1 0 5.4 0a2.7 2.7 0 1 0 -5.4 0M133.3 153a2.7 2.7 0 1 0 5.4 0a2.7 2.7 0 1 0 -5.4 0M99.3 172a2.7 2.7 0 1 0 5.4 0a2.7 2.7 0 1 0 -5.4 0M201.3 153a2.7 2.7 0 1 0 5.4 0a2.7 2.7 0 1 0 -5.4 0M167.3 172a2.7 2.7 0 1 0 5.4 0a2.7 2.7 0 1 0 -5.4 0M133.3 191a2.7 2.7 0 1 0 5.4 0a2.7 2.7 0 1 0 -5.4 0M235.3 172a2.7 2.7 0 1 0 5.4 0a2.7 2.7 0 1 0 -5.4 0M201.3 191a2.7 2.7 0 1 0 5.4 0a2.7 2.7 0 1 0 -5.4 0M167.3 210a2.7 2.7 0 1 0 5.4 0a2.7 2.7 0 1 0 -5.4 0" fill="#4BF29A" fill-opacity=".7"/>
<path d="M166.4 98a3.6 3.6 0 1 0 7.2 0a3.6 3.6 0 1 0 -7.2 0M132.4 117a3.6 3.6 0 1 0 7.2 0a3.6 3.6 0 1 0 -7.2 0M98.4 136a3.6 3.6 0 1 0 7.2 0a3.6 3.6 0 1 0 -7.2 0M200.4 117a3.6 3.6 0 1 0 7.2 0a3.6 3.6 0 1 0 -7.2 0M166.4 136a3.6 3.6 0 1 0 7.2 0a3.6 3.6 0 1 0 -7.2 0M132.4 155a3.6 3.6 0 1 0 7.2 0a3.6 3.6 0 1 0 -7.2 0M234.4 136a3.6 3.6 0 1 0 7.2 0a3.6 3.6 0 1 0 -7.2 0M200.4 155a3.6 3.6 0 1 0 7.2 0a3.6 3.6 0 1 0 -7.2 0M166.4 174a3.6 3.6 0 1 0 7.2 0a3.6 3.6 0 1 0 -7.2 0" fill="#9CFFC8"/>
<circle cx="170" cy="174" r="11" fill="none" stroke="#9CFFC8" stroke-width="1.5"/>
<circle cx="170" cy="174" r="4.5" fill="#9CFFC8"/>
</symbol>
</defs></svg>
<div class="shell">

<header>
  <div class="bar">
    <div class="logo">
      <svg class="mark" viewBox="0 0 340 340" aria-hidden="true"><use href="#q21-logo"/></svg>
      <h1>Wallet <span class="net-tag" id="network">…</span><span class="v-tag" translate="no">V1</span></h1>
    </div>
    <div class="push pulse" id="pulse" role="status" aria-live="polite">
      <span class="dot" id="sync-dot"></span>
      <b id="pulse-state">Connecting…</b>
      <span id="pulse-text"></span>
    </div>
    <div class="languages" id="languages" role="group" aria-label="Language">
      <button type="button" data-lang="en" aria-pressed="true" title="English">&#127482;&#127480;</button>
      <button type="button" data-lang="fr" aria-pressed="false" title="Français">&#127467;&#127479;</button>
      <button type="button" data-lang="ja" aria-pressed="false" title="&#26085;&#26412;&#35486;">&#127471;&#127477;</button>
    </div>
    <div class="modes" id="modes" role="group" aria-label="Display">
      <button type="button" data-mode="simple" aria-pressed="true">Simple</button>
      <button type="button" data-mode="full" aria-pressed="false">Full</button>
    </div>
  </div>
  <div class="sync-gauge"><i id="sync-gauge"></i></div>
</header>

<div class="content">

<nav class="tabs" id="tabs" aria-label="Wallet sections">
  <button type="button" data-view="balance" class="active">
    <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M3 7h18v12H3z"/><path d="M3 7l4-3h10l4 3"/><circle cx="16" cy="13" r="1.6"/></svg>
    Balance</button>
  <button type="button" data-view="mine">
    <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M13 2L4 14h6l-1 8 9-12h-6z"/></svg>
    Mine</button>
  <button type="button" data-view="receive">
    <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 4v13"/><path d="M6 12l6 6 6-6"/><path d="M4 20h16"/></svg>
    Receive</button>
  <button type="button" data-view="send">
    <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 20V7"/><path d="M6 12l6-6 6 6"/><path d="M4 4h16"/></svg>
    Send</button>
  <button type="button" data-view="channels">
    <svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="5" cy="12" r="2.6"/><circle cx="19" cy="12" r="2.6"/><path d="M7.6 10h8.8"/><path d="M7.6 14h8.8"/></svg>
    <span class="long">Private channel</span><span class="short">Channel</span></button>
  <button type="button" data-view="network">
    <svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M3 12h18"/><path d="M12 3a15 15 0 0 1 0 18a15 15 0 0 1 0-18"/></svg>
    Network</button>
  <button type="button" data-view="activity">
    <svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>
    Activity</button>
  <button type="button" data-view="info">
    <svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 11v5"/><path d="M12 8h.01"/></svg>
    Info</button>
</nav>

<main>

<div id="token-panel" class="warn" hidden>
  <h3>Access token required</h3>
  <p>
    The node requires a token. The launcher normally passes it in the address
    fragment; if you opened this page manually, enter the token given to
    <code>--rpc-token</code>.
  </p>
  <form id="token-form" class="buttons" autocomplete="off">
    <input type="password" id="token-input" placeholder="access token" autocomplete="off" spellcheck="false">
    <button type="submit" class="action" style="margin-top:0">Unlock</button>
  </form>
</div>

<div id="error" class="warn" hidden>
  <h3>Node unreachable</h3>
  <p id="error-detail"></p>
</div>

<div id="ended" class="warn" hidden>
  <h3>The wallet has stopped</h3>
  <p>This page no longer shows anything. Start Q21 Wallet again: it opens a new page. You can close this one.</p>
</div>

<div id="clock-banner" class="warn" hidden>
  <h3>This computer's clock seems late</h3>
  <p>
    Several peers sent blocks dated in this computer's future, and they were
    refused. A clock running late cuts the wallet off from the network. Set
    this computer to the right time (automatic time), then restart the
    wallet.
  </p>
  <p class="help" id="clock-detail"></p>
</div>

<div id="sync-banner" class="catchup" hidden>
  <div class="head">
    <span class="spinner" aria-hidden="true"></span>
    <h3 id="catchup-title">Catching up on chain history</h3>
  </div>
  <div id="catchup-measure">
    <div class="progress"><i id="catchup-bar"></i></div>
    <div class="figures">
      <span id="catchup-position">—</span>
      <span id="catchup-speed">—</span>
    </div>
  </div>
  <p id="sync-note"></p>
  <p id="catchup-restored" hidden>
    <strong>If you have just restored a wallet</strong>, your funds will
    reappear at the end of this step: they are in the chain, and your machine
    has not read them yet. The displayed balance is incomplete until then.
  </p>
  <p id="sync-detail"></p>
</div>

<div id="verify-panel" hidden></div>

<div class="hold-veil" id="hold-veil" hidden>
  <div class="hold-box" id="hold-dialog" role="dialog" aria-modal="true" aria-labelledby="hold-title" aria-describedby="hold-question" tabindex="-1">
    <button type="button" class="hold-x" id="hold-close" aria-label="Close"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M6 6l12 12"/><path d="M18 6L6 18"/></svg></button>
    <h3 class="hold-title" id="hold-title">The network is full</h3>
    <p class="hold-question" id="hold-question"></p>
    <div class="recap" id="hold-recap"></div>
    <label for="hold-fee">Maximum fee (Q21)</label>
    <input type="text" id="hold-fee" placeholder="0.00000000" inputmode="decimal" spellcheck="false" autocomplete="off">
    <div class="help" id="hold-fee-note" aria-live="polite"></div>
    <div id="hold-error" aria-live="polite"></div>
    <div class="hold-buttons">
      <button type="button" class="s-ghost" id="hold-no">No, I cancel</button>
      <button type="button" class="s-go" id="hold-yes">Yes, I accept</button>
    </div>
  </div>
</div>

<section id="simple" class="simple" aria-label="Simple mode">
  <nav class="s-nav" id="s-nav" aria-label="Wallet sections">
    <button type="button" data-s="home" aria-current="page"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 11l8-7 8 7"/><path d="M6 9.5V20h12V9.5"/></svg><span>Home</span></button>
    <button type="button" data-s="send"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 20V7"/><path d="M6 12l6-6 6 6"/><path d="M4 4h16"/></svg><span>Send</span></button>
    <button type="button" data-s="receive"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 4v13"/><path d="M6 12l6 6 6-6"/><path d="M4 20h16"/></svg><span>Receive</span></button>
    <button type="button" data-s="history"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg><span>History</span></button>
  </nav>

  <div class="s-screen" id="s-home">
    <div class="s-banner">
      <span><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3l8 3v6c0 4.5-3.4 8.2-8 9-4.6-.8-8-4.5-8-9V6z"/><path d="M8.5 12l2.5 2.5 4.5-5"/></svg>Your backup code is your wallet. Check it once, on paper.</span>
      <button type="button" class="s-ghost" data-full="info">Check my code</button>
    </div>
    <div class="s-row">
      <div class="s-mine">
        <div class="s-mine-col">
          <button type="button" class="s-logo" id="s-mine" aria-pressed="false" aria-label="Start or stop mining">
            <svg viewBox="0 0 340 340" aria-hidden="true"><use href="#q21-logo"/><g class="hot"><path d="M170 34L170 18M180.7 34.4L181.9 18.5M191.3 35.7L193.8 19.9M201.7 37.8L205.5 22.2M212 40.7L217 25.4M222 44.4L228.2 29.6M231.7 48.8L239 34.6M241.1 54L249.4 40.4M249.9 60L259.3 47M258.3 66.6L268.7 54.4M266.2 73.8L277.5 62.5M273.4 81.7L285.6 71.3M280 90.1L293 80.7M286 98.9L299.6 90.6M291.2 108.3L305.4 101M295.6 118L310.4 111.8"/></g></svg>
          </button>
          <span class="s-hint" id="s-mine-hint">Press to mine</span>
        </div>
        <div class="s-mine-text">
          <p class="s-title" id="s-mine-title">One click to mine with your computer</p>
          <p class="s-line on" id="s-line-on" hidden><span translate="no">&gt; running q21_</span> · <span id="s-rate">0</span> <span>attempts/s</span></p>
          <p class="s-line" id="s-line-off"><span translate="no">&gt;</span> <span>stopped</span></p>
          <div class="s-stats">
            <div><b class="gain" id="s-earned">—</b><span>Q21 earned since launch</span></div>
            <div><b id="s-blocks">—</b><span>blocks found</span></div>
          </div>
          <div class="warn" id="s-mining-warning" hidden></div>
        <p class="help">It is a lottery: nothing is promised. Each reward becomes spendable after a waiting period.</p>
        </div>
      </div>
      <div class="s-balance">
        <div>
          <div class="s-k">Your balance</div>
          <div class="s-big" id="s-balance">…</div>
          <div class="s-sub" id="s-pending" hidden>+ <span id="s-pending-v"></span> <span>Q21 on the way from mining</span></div>
          <div class="s-sub" id="s-held-line" hidden><span>including</span> <span id="s-held-v"></span> <span>Q21 waiting to leave</span></div>
        </div>
        <div class="s-actions">
          <button type="button" class="s-dark" data-s-go="receive"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 4v13"/><path d="M6 12l6 6 6-6"/><path d="M4 20h16"/></svg>Receive</button>
          <button type="button" class="s-outline" data-s-go="send"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 20V7"/><path d="M6 12l6-6 6 6"/><path d="M4 4h16"/></svg>Send</button>
        </div>
      </div>
    </div>
    <div class="s-recent" id="s-held" hidden>
      <div class="s-recent-head"><h3>Waiting to leave</h3></div>
      <div id="s-held-list"></div>
    </div>
    <div class="s-recent">
      <div class="s-recent-head"><h3>Latest activity</h3><button type="button" class="s-link" data-s-go="history">See all</button></div>
      <div id="s-recent"><p class="help">Loading…</p></div>
    </div>
  </div>

  <div class="s-screen" id="s-send" hidden>
    <h2 class="s-h">Send Q21</h2>
    <form class="s-card" id="s-send-form" autocomplete="off" novalidate>
      <div id="s-contacts-zone" hidden>
        <div class="s-k2">My contacts</div>
        <div class="s-chips" id="s-contacts"></div>
      </div>
      <label for="s-to">Recipient address</label>
      <input type="text" id="s-to" placeholder="tq21…" spellcheck="false" autocomplete="off" autocapitalize="none">
      <div class="s-who" id="s-who" hidden><span>Contact</span> <b id="s-who-name" translate="no"></b></div>
      <div class="help">A typo? The wallet spots it and blocks the payment.</div>
      <label for="s-amount">Amount (Q21)</label>
      <input type="text" id="s-amount" placeholder="0.00000000" inputmode="decimal" spellcheck="false" autocomplete="off">
      <div class="help"><span>Available</span> <b id="s-avail">…</b> <span translate="no">Q21</span></div>
      <div class="s-k2" id="s-speed-label">Speed</div>
      <div class="s-seg" id="s-speeds" role="group" aria-labelledby="s-speed-label">
        <button type="button" data-p="economy" aria-pressed="false">Economy</button>
        <button type="button" data-p="normal" aria-pressed="true">Normal</button>
        <button type="button" data-p="fast" aria-pressed="false">Fast</button>
      </div>
      <div class="help">The fee follows the speed. When the network is busy, Fast pays more to go first.</div>
      <button type="submit" class="s-go" id="s-review">Review</button>
    </form>
    <div class="s-card" id="s-confirm" hidden>
      <h3 class="s-h3" id="s-confirm-title" tabindex="-1">Confirm the payment</h3>
      <div class="warn">
        <h3>A payment is final</h3>
        <p>Read the address carefully: no one will be able to undo a mistake.</p>
      </div>
      <div class="recap" id="s-recap"></div>
      <div class="s-two">
        <button type="button" class="s-ghost" id="s-back">Back</button>
        <button type="button" class="s-go" id="s-send-now">Send now</button>
      </div>
    </div>
    <div id="s-send-result" aria-live="polite"></div>
    <button type="button" class="s-link" data-full="send">Full mode: several recipients, fee by hand</button>
  </div>

  <div class="s-screen" id="s-receive" hidden>
    <h2 class="s-h">Receive Q21</h2>
    <div class="s-card s-recv">
      <div class="s-qr" id="s-qr" role="img" aria-label="QR code of your address"></div>
      <div class="s-recv-text">
        <h3>Your address</h3>
        <p class="help">Give this address to the person who wants to send you Q21. It is a bit like your bank details.</p>
        <div class="s-addr chunks" id="s-addr" translate="no">…</div>
        <div class="s-two">
          <button type="button" class="s-go" id="s-copy" disabled>Copy the address</button>
          <button type="button" class="s-ghost" id="s-share" hidden>Share</button>
        </div>
        <div id="s-receive-note" aria-live="polite"></div>
      </div>
    </div>
    <p class="help">Tip: create a new address for each person. It is free, and no one can link your payments together.</p>
    <div class="s-two">
      <button type="button" class="s-ghost" id="s-new-address">New address</button>
      <button type="button" class="s-link" data-full="receive">Full mode: all your addresses</button>
    </div>
  </div>

  <div class="s-screen" id="s-history" hidden>
    <h2 class="s-h">History</h2>
    <div class="s-seg" id="s-kinds" role="group" aria-label="Show only">
      <button type="button" data-k="all" aria-pressed="true">All</button>
      <button type="button" data-k="receive" aria-pressed="false">Received</button>
      <button type="button" data-k="send" aria-pressed="false">Sent</button>
      <button type="button" data-k="mining" aria-pressed="false">Mining</button>
    </div>
    <div class="s-card s-list" id="s-history-list"><p class="help">Loading…</p></div>
    <div class="s-two">
      <button type="button" class="s-ghost" id="s-more" hidden>Show more</button>
      <button type="button" class="s-link" data-full="activity">Full mode: every detail</button>
    </div>
  </div>

  <p class="s-foot" translate="no">privacy is necessary for an open society in the electronic age</p>
</section>

<section class="view" id="view-balance">
  <div class="hero">
    <div class="k">Available</div>
    <div id="balance-big">…</div>
    <div class="n" id="balance-held" hidden><span>including</span> <span id="balance-held-v"></span> <span>Q21 waiting to leave</span></div>
    <div class="n" id="balance-note">Loading…</div>
    <div class="quick">
      <button type="button" data-go="receive">
        <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 4v13"/><path d="M6 12l6 6 6-6"/><path d="M4 20h16"/></svg>
        Receive</button>
      <button type="button" data-go="send">
        <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 20V7"/><path d="M6 12l6-6 6 6"/><path d="M4 4h16"/></svg>
        Send</button>
      <button type="button" data-go="mine">
        <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M13 2L4 14h6l-1 8 9-12h-6z"/></svg>
        Mine</button>
    </div>
  </div>
  <h2>Details</h2>
  <div class="grid" id="balance-tiles"></div>
  <div class="note">
    <h3>Why part of the balance is immature</h3>
    <p>
      A mining reward can only be spent after a long maturity period. Until it
      has elapsed, the amount exists and belongs to you, but no transaction can
      spend it. It is counted separately rather than folded into a total that
      would be wrong.
    </p>
  </div>
</section>

<section class="view" id="view-mine" hidden>
  <h2>Mining</h2>
  <div class="card">
    <div class="switch-row">
      <div class="title">
        <h3 id="mining-title">Your machine is not mining</h3>
        <p id="mining-sub">Mining searches for the next block. It uses all CPU cores.</p>
      </div>
      <button type="button" class="switch" id="mining-switch" aria-pressed="false"
              aria-label="Turn mining on"><i></i></button>
    </div>
    <div class="rate">
      <span class="n" id="mining-rate">0</span>
      <span class="u">attempts per second</span>
    </div>
    <div class="warn" id="mining-warning" hidden></div>
    <svg class="sparkline" id="mining-sparkline" viewBox="0 0 300 52" preserveAspectRatio="none"
         role="img" aria-label="Mining rate over the last few minutes"></svg>
    <div class="grid" style="margin-top:1rem">
      <div class="tile highlight"><div class="k">Earned by mining</div><div class="v" id="mining-earned">0</div>
        <div class="n">since launch, including immature rewards</div></div>
      <div class="tile"><div class="k">Blocks found</div><div class="v" id="mining-blocks">0</div>
        <div class="n">since launch</div></div>
      <div class="tile"><div class="k">Attempts</div><div class="v" id="mining-total">0</div>
        <div class="n">Number of tries your computer made to find a block</div></div>
      <div class="tile"><div class="k">Last block</div><div class="v" id="sync-speed">—</div>
        <div class="n" id="speed-note">The last 10 blocks came about every 2 minutes</div></div>
      <div class="tile"><div class="k">Mining memory</div><div class="v" id="mining-memory">—</div>
        <div class="n" id="mining-memory-note">Memory that mining uses; it grows a little about every 2 months</div></div>
    </div>
  </div>

  <h2>Your blocks</h2>
  <div id="mining-finds"></div>
  <div class="note">
    <h3>What your machine does when this switch is on</h3>
    <p>
      It searches a two-gigabyte table in memory, hundreds of thousands of
      times per second, looking for a value that meets the current difficulty.
      It is a lottery: you do not win every time, and you win more often the
      faster you search.
    </p>
    <p>
      The reward for a block found is paid to an address in this wallet. It
      can only be spent after the maturity period.
    </p>
  </div>
</section>

<section class="view" id="view-receive" hidden>
  <h2>Receive</h2>
  <div class="card" id="my-address-card">
    <h3>Your address</h3>
    <p class="help">Give this address to the person who wants to send you
      Q21. It is a bit like your bank details.</p>
    <div id="my-address"><p class="help">Loading…</p></div>
  </div>
  <div class="note">
    <h3>Which address should I give?</h3>
    <p>
      The one above. Your older addresses stay valid forever: nothing gets
      lost.
    </p>
  </div>
  <p class="help">
    Tip: create a new address for each person. It is free, and no one can
    link your payments together.
  </p>
  <div class="buttons">
    <button type="button" class="action" id="new-address-button">New address</button>
  </div>
  <div id="new-address-zone"></div>
  <h2>Your addresses</h2>
  <div class="note">
    <h3>Why you have several</h3>
    <p>
      All your addresses come from your backup code: it is enough to get them
      all back. Your balance is their total. Mining creates one per block
      found: they are tidied away below.
    </p>
  </div>
  <div class="search-box">
    <label for="address-filter">Search your addresses</label>
    <input id="address-filter" type="search" autocomplete="off" spellcheck="false"
           placeholder="a name, a number (#12) or part of an address">
    <p class="help" id="address-count"></p>
    <div class="buttons" id="mining-zone" hidden>
      <button type="button" class="flat" id="mining-addresses-button">Also show the mining addresses</button>
    </div>
  </div>
  <div id="address-list"></div>
  <div class="buttons" id="more-zone" hidden>
    <button type="button" class="flat" id="more-button">Show more</button>
  </div>
</section>

<section class="view" id="view-send" hidden>
  <h2>Send Q21</h2>
  <div class="card">
  <form id="send-form" autocomplete="off">
    <div id="book-pick" hidden>
      <label for="book-select">My contacts</label>
      <select id="book-select"></select>
      <div class="help">Choose a contact and the address fills in by itself.</div>
    </div>
    <label for="address-field">Recipient address</label>
    <input type="text" id="address-field" placeholder="tq21…" spellcheck="false" autocomplete="off">
    <div class="help">A typo? The wallet spots it and blocks the payment.</div>

    <label for="amount-field">Amount (Q21)</label>
    <input type="text" id="amount-field" placeholder="0.00000000" inputmode="decimal" spellcheck="false" autocomplete="off">
    <div class="help" id="amount-help">Up to 8 digits after the decimal point.</div>

    <div id="extra-recipients"></div>
    <div class="buttons">
      <button type="button" class="secondary" id="add-recipient-button">+ Add a recipient</button>
    </div>
    <div class="help">Pay several people in one payment, and pay the fee only once.</div>

    <label for="priority-field">Speed</label>
    <select id="priority-field">
      <option value="economy">Economy: may wait several blocks</option>
      <option value="normal" selected>Normal</option>
      <option value="fast">Fast: next block, pays more</option>
    </select>
    <div class="help">The fee follows the speed. When the network is busy, Fast pays more to go first.</div>

    <label for="fee-field">Network fee (Q21)</label>
    <input type="text" id="fee-field" placeholder="0.00000000" inputmode="decimal" spellcheck="false" autocomplete="off">
    <div class="help" id="fee-help">Calculated automatically. You can change it.</div>

    <label for="inputs-field">Fee setting (advanced)</label>
    <input type="text" id="inputs-field" value="2" inputmode="numeric" spellcheck="false" autocomplete="off">
    <div class="help">
      Leave 2. If the payment is refused for “fee too low”, put 3 or 4, then
      Recalculate the fee.
    </div>
    <div class="buttons">
      <button type="button" class="secondary" id="estimate-button">Recalculate the fee</button>
      <button type="submit" class="action" id="review-button">Review</button>
    </div>
  </form>
  </div>

  <div id="confirmation" hidden>
    <h2>Confirm the payment</h2>
    <div class="warn">
      <h3>A payment is final</h3>
      <p>
        Read the address carefully: no one will be able to undo a mistake.
      </p>
    </div>
    <div class="recap" id="recap"></div>
    <div class="buttons">
      <button type="button" class="secondary" id="cancel-button">Back</button>
      <button type="button" class="action" id="send-button">Send now</button>
    </div>
  </div>

  <div id="send-result"></div>

  <div id="held-send" hidden>
    <h2>Waiting to leave</h2>
    <div class="card" id="held-send-list"></div>
  </div>

  <h2 id="book-title">My contacts</h2>
  <div class="card" id="book-card">
    <p class="help">Save the addresses you send to under a name: Mum, Dad, an exchange… Each address is checked before it is saved.</p>
    <div id="book-list"><p class="help">Loading…</p></div>
    <details class="fold" id="book-add" style="margin-bottom:0">
      <summary>Add a contact</summary>
      <form id="book-form" autocomplete="off">
        <label for="book-name">Contact name</label>
        <input type="text" id="book-name" maxlength="64" spellcheck="false" autocomplete="off">
        <label for="book-address">Address</label>
        <input type="text" id="book-address" placeholder="tq21…" spellcheck="false" autocomplete="off" autocapitalize="none">
        <label for="book-note">What is it for? (optional)</label>
        <input type="text" id="book-note" maxlength="120" spellcheck="false" autocomplete="off">
        <div class="buttons">
          <button type="submit" class="action" id="book-review">Check</button>
        </div>
      </form>
      <div id="book-confirm"></div>
    </details>
    <div id="book-result" aria-live="polite"></div>
  </div>
</section>

<section class="view" id="view-channels" hidden>
  <h2>Private channel</h2>
  <p class="lede">Pay the people close to you in a second, almost without fees.</p>
  <p class="help" id="channel-reach" hidden></p>
  <div id="channel-state"><p class="help">Loading…</p></div>

  <div id="channel-zone" hidden>
    <div class="card" id="names-card">
      <h2 id="name-title">My names</h2>
      <p class="help" id="name-lede"></p>
      <div id="name-list"></div>
      <form id="name-form" autocomplete="off" hidden>
        <label for="name-field">Your name</label>
        <input type="text" id="name-field" maxlength="31" spellcheck="false" autocomplete="off" autocapitalize="none">
        <div class="help">
          3 to 30 characters: lowercase letters, digits and hyphens. This name
          is yours forever, tied to your backup code. 3 names at most.
        </div>
        <div class="buttons">
          <button type="button" class="secondary" id="name-cancel-button">Back</button>
          <button type="submit" class="action" id="name-check-button">Check</button>
        </div>
      </form>
      <div id="name-result"></div>
      <div id="identity-body"><p class="help">Loading…</p></div>
    </div>

    <ol class="steps" id="channel-steps">
      <li><b aria-hidden="true">1</b><span>Find someone by their name</span></li>
      <li><b aria-hidden="true">2</b><span>Check together with words read aloud</span></li>
      <li><b aria-hidden="true">3</b><span>Pay in a second</span></li>
    </ol>

    <div class="duo">
      <div class="duo-side">
        <div class="card" id="contacts-card">
          <h2>My verified contacts</h2>
          <div id="contact-rows"><p class="help">Loading…</p></div>
        </div>

        <div class="card" id="find-card">
          <form id="find-form" autocomplete="off">
            <label for="find-field">Find someone by their name</label>
            <div class="find-row">
              <input type="text" id="find-field" maxlength="31" placeholder="their name" spellcheck="false" autocomplete="off" autocapitalize="none">
              <button type="submit" class="action" id="find-button">Search</button>
            </div>
          </form>
          <div id="find-result"></div>
        </div>

        <details class="fold">
          <summary>Other ways to add someone</summary>
          <form id="contact-add-form" autocomplete="off">
            <label for="contact-label-field">Your name for this contact</label>
            <input type="text" id="contact-label-field" maxlength="64" spellcheck="false" autocomplete="off">
            <label for="contact-source-field">Found by</label>
            <select id="contact-source-field">
              <option value="peer">A wallet connected right now</option>
              <option value="owner">Their identity address</option>
              <option value="name">Their registered name</option>
            </select>
            <input type="text" id="contact-name-field" maxlength="31" spellcheck="false" autocomplete="off" autocapitalize="none" hidden>
            <select id="contact-peer-field"></select>
            <input type="text" id="contact-owner-field" spellcheck="false" autocomplete="off" hidden>
            <div class="help" id="contact-source-help"></div>
            <div class="buttons">
              <button type="submit" class="action">Add</button>
            </div>
          </form>
        </details>
      </div>

      <div class="card" id="channel-panel">
        <div id="channel-note" aria-live="polite"></div>
        <div id="panel-body"><p class="help">Loading…</p></div>

        <div id="channel-open-card" hidden>
          <form id="channel-open-form" autocomplete="off">
            <label for="channel-capacity-field">Amount to set aside (Q21)</label>
            <input type="text" id="channel-capacity-field" placeholder="0.00000000" inputmode="decimal" spellcheck="false" autocomplete="off">
            <div class="help" id="channel-capacity-help"></div>
            <div class="help" id="channel-minimum-help"></div>
            <div class="recap" id="channel-open-preview" hidden></div>
            <div class="buttons">
              <button type="submit" class="action" id="channel-review-button">Review</button>
            </div>
          </form>
        </div>

        <div id="channel-open-confirmation" hidden>
          <div class="warn">
            <h3>Funds set aside for this channel</h3>
            <p>
              This amount is set aside for this channel. You pay this person
              with it, and what remains comes back to your balance when the
              channel closes.
            </p>
            <p id="channel-open-delay"></p>
          </div>
          <div class="recap" id="channel-open-recap"></div>
          <div class="warn" id="channel-open-unverified" hidden>
            <h3>Not a verified contact</h3>
            <p>
              Nothing proves who is behind it. Check together first with the
              words read aloud.
            </p>
            <label class="assume"><input type="checkbox" id="channel-open-assume"> I know who it is</label>
          </div>
          <div class="buttons">
            <button type="button" class="secondary" id="channel-open-cancel">Back</button>
            <button type="button" class="action" id="channel-open-button">Open the channel</button>
          </div>
        </div>

        <div id="channel-action"></div>
        <div id="panel-history"></div>
        <div id="panel-foot"></div>
      </div>
    </div>

    <details class="fold" id="channel-all" hidden>
      <summary>All my channels <span class="badge gray" id="channel-all-count"></span></summary>
      <p>Every channel in use, also with peers who are not in your contacts.</p>
      <div class="scroll">
        <table>
          <thead><tr><th>With</th><th>You can send</th><th>Arriving</th><th>They can send</th><th>Set aside</th></tr></thead>
          <tbody id="channel-rows"></tbody>
        </table>
      </div>
      <p class="help">
        “Arriving” is a payment you received: it becomes final in about a
        second.
      </p>
    </details>

    <div class="card" id="channel-archive">
      <h2 class="archive-head">
        <button type="button" id="archive-toggle" aria-expanded="false" aria-controls="archive-body">
          <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M9 6l6 6-6 6"/></svg>
          <span>Archives</span>
          <span class="badge gray" id="channel-archive-count">0</span>
        </button>
      </h2>
      <div id="archive-body" hidden>
        <div class="archive-filters">
          <label>Month <select id="archive-month"></select></label>
          <label>Year <select id="archive-year"></select></label>
        </div>
        <div class="scroll">
          <table>
            <thead><tr><th>Closed on</th><th>With</th><th class="num">Put in</th><th class="num">Paid or received</th><th class="num">Came back</th></tr></thead>
            <tbody id="channel-archive-rows"></tbody>
          </table>
        </div>
        <p class="help">Closed channels, kept for good. Their funds are back in your balance; each close also shows in the Activity.</p>
      </div>
    </div>
  </div>

  <div class="note">
    <h3>What is a private channel?</h3>
    <p>
      You set an amount aside for one person. Then you pay each other
      instantly and almost for free. When it closes, each one gets their share
      back.
    </p>
  </div>
</section>

<section class="view" id="view-network" hidden>
  <h2>The network</h2>
  <div class="card">
    <div class="switch-row">
      <div class="title">
        <h3 id="tor-title">Tor is off</h3>
        <p id="tor-sub">Other computers on the network see your internet address. Turn Tor on to stay anonymous.</p>
      </div>
      <button type="button" class="switch" id="tor-switch" aria-pressed="false"
              aria-label="Use Tor"><i></i></button>
    </div>
    <div class="n" id="tor-state" style="margin-top:.4rem"></div>
    <div class="note">
      <p id="tor-source">Tor is already included in the wallet: nothing to install, it starts by itself.</p>
      <p>The change applies the next time the wallet starts.</p>
    </div>
  </div>
  <div class="card">
    <div class="switch-row">
      <div class="title">
        <h3 id="reachable-title">You use the network</h3>
        <p id="reachable-sub">Your wallet connects to others to work. That is all it needs.</p>
      </div>
      <button type="button" class="switch" id="reachable-switch" aria-pressed="false"
              aria-label="Become a node"><i></i></button>
    </div>
    <div class="n" id="reachable-state" style="margin-top:.4rem"></div>
    <div class="warn" id="reachable-warning" hidden></div>
    <div class="note">
      <p>A node is a computer that welcomes the others. The more there are, the stronger and more independent Q21 is.</p>
      <p id="reachable-note">Your internet address will be visible: turn Tor on just above to hide it.</p>
    </div>
  </div>
  <div class="hero">
    <div class="k">Network hash rate</div>
    <div id="network-big">…</div>
    <div class="n" id="network-note">Measuring…</div>
  </div>
  <div class="grid" style="margin-top:.8rem">
    <div class="tile"><div class="k">Your machine</div>
      <div class="v" id="network-mine">—</div>
      <div class="n" id="network-share">measured on your machine, live</div></div>
    <div class="tile"><div class="k">Computers connected to yours</div>
      <div class="v" id="network-peers">0</div>
      <div class="n">your direct neighbors, not the whole network</div></div>
  </div>
  <div class="note">
    <h3>Why we don't tell you “how many miners”</h3>
    <p>
      Because nobody can know, and a made-up figure would be worse than no
      figure at all. A miner does not announce itself: it just produces
      blocks. Nothing distinguishes a thousand machines from one person who
      owns a thousand.
    </p>
    <p>
      And Q21 makes counting even harder, on purpose: your wallet uses
      <strong>a different address for each reward</strong>, so that your
      earnings cannot be linked together. Counting miner addresses would
      amount to counting blocks.
    </p>
    <p>
      What can be measured, on the other hand, cannot be faked: <strong>the
      work actually spent</strong>. It can be read from the difficulty, which
      adjusts so that a block is found every two minutes. Compared with what
      <em>your</em> machine does, it gives your share, shown above.
    </p>
  </div>
</section>

<section class="view" id="view-activity" hidden>
  <h2>Activity</h2>
  <div id="activity-note"></div>
  <div id="bump-zone"></div>
  <div id="held-activity" hidden>
    <h2>Waiting to leave</h2>
    <div class="card" id="held-activity-list"></div>
  </div>
  <div class="filters" id="activity-filters" role="group" aria-label="Show only">
    <button type="button" class="flat active" data-filter="all">All</button>
    <button type="button" class="flat" data-filter="mining">Mining</button>
    <button type="button" class="flat" data-filter="receive">Received</button>
    <button type="button" class="flat" data-filter="send">Sent</button>
  </div>
  <div class="scroll">
    <table>
      <thead><tr><th>Type</th><th>Received</th><th>Sent</th><th>Confirmations</th><th>Block</th><th>Date</th><th>Reference</th></tr></thead>
      <tbody id="movements"></tbody>
    </table>
  </div>
  <div class="buttons" id="activity-more-zone" hidden>
    <button type="button" class="flat" id="activity-more-button">Show older movements</button>
  </div>
  <div id="columns-note"></div>
</section>

<section class="view" id="view-info" hidden>
  <h2>Your security</h2>
  <div class="card">
    <div class="switch-row">
      <div class="title">
        <h3>The backup code is your wallet</h3>
        <p>The file on this disk is only a working copy.</p>
      </div>
    </div>
    <p style="margin-top:.8rem">
      With this code, you get your whole wallet back — addresses and funds —
      on any computer: Windows, Mac, Linux or Raspberry Pi. Just choose
      “I already have a backup code”.
    </p>
    <p class="help">
      If a private channel was open, your share comes back to your balance
      when the other person closes it. They close at the state they choose:
      a restored wallet can no longer contest an older one.
    </p>
    <div class="note warn" style="margin-bottom:0">
      <h3>Two things you must never do</h3>
      <p>Never take a photo of this code and never save it online: anyone who
      reads it can take your funds. Do not confuse it with your
      <strong>passphrase</strong>, which only protects the wallet on this
      computer.</p>
      <p>Nobody needs this code but you: not someone helping you, not the
      project, not a website, not a program that talks with you. Anyone who asks for it
      wants your funds. It is only ever typed on this computer: on the first
      screen of a new wallet, to restore it, and in the test below.</p>
    </div>
    <details class="fold" id="backup-check" style="margin-bottom:0">
      <summary>Test my backup code</summary>
      <p>
        Check that the code written on your sheet is right, without changing
        anything in your wallet.
      </p>
      <p class="help">The code stays on your computer and is never saved.</p>
      <p class="help">No website can do this test. If any other page asks for your code, close it.</p>
      <form id="backup-form" autocomplete="off">
        <label for="backup-field">Code from your sheet</label>
        <input type="text" id="backup-field" spellcheck="false" autocomplete="off" autocapitalize="none" autocorrect="off">
        <p class="help">Type it from your sheet: pasting is not accepted here. Only its beginning and its last four characters stay visible.</p>
        <div class="buttons">
          <button type="submit" class="action" id="backup-button">Test my code</button>
        </div>
      </form>
      <div id="backup-result"></div>
    </details>
  </div>

  <h2>Wallet</h2>
  <div class="grid" id="info-tiles"></div>
  <details class="fold">
    <summary>Why Q21 resists quantum computers</summary>
    <p>
      This wallet's signatures rest on ML-DSA, the lattice-based scheme
      standardized by NIST in 2024 as FIPS&nbsp;204. Q21 uses the strongest
      parameter set, ML-DSA-87, whose target security matches level&nbsp;5 —
      on the order of AES-256.
    </p>
    <p>
      This is what sets the project apart. The ECDSA signatures that protect
      most chains today fall to Shor's algorithm as soon as a large enough
      quantum computer exists; these rest on no problem that Shor's algorithm
      solves. The price shows in the figures above: a 2,592-byte public key
      and a 4,627-byte signature, where ECDSA needs a few dozen bytes.
    </p>
    <p>
      The core does not implement this scheme itself: writing your own
      lattice-based signature would be professional malpractice. It plugs in
      an existing, widely used implementation, which has not yet had a
      formal external audit.
    </p>
  </details>
  <h2>Chain</h2>
  <div class="grid" id="chain-tiles"></div>

  <details class="fold">
    <summary>For developers</summary>
    <p>
      The node serves a JSON-RPC API at <code>POST /rpc</code> —
      <code>listmethods</code> lists the methods. The session access token
      is sent as <code>Authorization: Bearer</code>; it never leaves
      this page. Nothing else is written to the browser except the token and
      the language choice, both cleared when the tab closes. The explorer
      and the wallet are served by the same process, on the same port, with
      no external resource.
    </p>
  </details>

  <h2>Close</h2>
  <div class="note">
    <p>
      This wallet is served by a node running in the window the launcher
      opened. This button asks it to shut down cleanly: it writes out the
      mempool, the state snapshot and the wallet, then exits.
    </p>
    <p>
      This is the recommended way to stop. Closing the launcher window also
      works. <strong>Ctrl-C</strong> works too, but Windows then asks its own
      question — “Terminate batch job (Y/N)?”: answer <strong>Y</strong>;
      everything has already been saved by then.
    </p>
    <div class="buttons">
      <button type="button" class="action" id="close-button" style="margin-top:0">Close the wallet</button>
    </div>
    <p id="close-note" class="help"></p>
  </div>
</section>

<footer>
  <p style="margin:0 0 .6rem">
    <a class="flat" id="explorer-link" href="/">Chain explorer</a> —
    everything your node has verified, browsable without trusting anyone.
  </p>
  Testnet — the Q21 mined here have no value, and never will. Research
  software, not externally audited.
</footer>

</main>
</div>
</div>

<script>
/* =======================================================================
   Languages — English (source), French, Japanese
   =======================================================================

   The page is written in English. Rather than scatter translation
   identifiers across several hundred places — which would have missed all
   the text the script builds at run time — it is translated by matching the
   source text.

   Each text node keeps its English original. Switching language replaces
   it; going back to English restores it. A mutation observer covers what the
   script writes afterwards, so that a translation is not lost at the first
   data refresh.

   What is not translated stays in English, never empty: a sentence in the
   wrong language can be understood, a missing sentence cannot.

   Nothing leaves the page: no translation service, no request.
*/
const I18N = {"fr": {"Result unknown": "Résultat inconnu", "The wallet did not answer: the payment may have left. Look at History before sending again.": "Le portefeuille n'a pas répondu\u00a0: le paiement est peut-être parti. Regardez l'historique avant de renvoyer.", "It may wait a few blocks before it is confirmed. You will see it in History.": "Il peut attendre quelques blocs avant d'être confirmé. Vous allez le voir dans l'historique.", "Home": "Accueil", "History": "Historique", "Receive Q21": "Recevoir du Q21", "Economy": "Économique", "Fast": "Rapide", "Share": "Partager", "QR code of your address": "QR code de votre adresse", "Full mode: several recipients, fee by hand": "Mode complet\u00a0: plusieurs destinataires, frais à la main", "Full mode: all your addresses": "Mode complet\u00a0: toutes vos adresses", "Full mode: every detail": "Mode complet\u00a0: tous les détails", "It will be confirmed in about 2 minutes, at the next block. You will see it in History.": "Il sera confirmé dans 2 minutes environ, au prochain bloc. Vous allez le voir dans l'historique.", "The network is busy right now: the wallet does not pay more on its own. Wait a few blocks, then try again.": "Le réseau est saturé en ce moment\u00a0: le portefeuille ne paie pas plus de lui-même. Attendez quelques blocs, puis réessayez.", "The fee changed after your review: nothing was sent. Check the new figures.": "Les frais ont changé depuis votre vérification\u00a0: rien n'a été envoyé. Vérifiez les nouveaux montants.", "The fee is too low for the network right now. Try again with the speed Fast.": "Les frais sont trop bas pour le réseau en ce moment. Réessayez avec la vitesse Rapide.", "Name registration": "Enregistrement d'un nom", "Nothing of this kind yet.": "Rien de ce type pour l'instant.", "Some blocks could not be read: the full mode says what to do.": "Certains blocs n'ont pas pu être lus\u00a0: le mode complet indique quoi faire.", "Simple": "Simple", "Full": "Complet", "Display": "Affichage", "Simple mode": "Mode simple", "Your backup code is your wallet. Check it once, on paper.": "Votre code de sauvegarde est votre portefeuille. Vérifiez-le une fois, sur papier.", "Check my code": "Vérifier mon code", "Start or stop mining": "Activer ou arrêter le minage", "Press to mine": "Appuyez pour miner", "On · press to stop": "Actif · appuyez pour arrêter", "One click to mine with your computer": "Un clic pour miner avec votre ordinateur", "Your computer is mining Q21": "Votre ordinateur mine du Q21", "Q21 earned since launch": "Q21 gagnés depuis le lancement", "blocks found": "blocs trouvés", "It is a lottery: nothing is promised. Each reward becomes spendable after a waiting period.": "C'est une loterie\u00a0: rien n'est promis. Chaque gain devient utilisable après un délai d'attente.", "Your balance": "Votre solde", "Q21 on the way from mining": "Q21 en route depuis le minage", "Latest activity": "Derniers mouvements", "See all": "Tout voir", "Mining reward": "Récompense de minage", "Payment sent": "Paiement envoyé", "Payment received": "Paiement reçu", "Nothing yet. Press the button to mine, or receive Q21.": "Rien pour l'instant. Appuyez sur le bouton pour miner, ou recevez du Q21.", "The other wallet asked for it. Go on only if you know this person and are talking with them now, face to face or on a call to or from a number you already had. The words prove the wallet belongs to the voice you hear; they cannot prove whose voice it is: a voice can be imitated. Q21 has no support desk, and nobody from the project verifies wallets.": "L'autre portefeuille l'a demandée. Ne continuez que si vous connaissez cette personne et lui parlez en ce moment, en face à face ou lors d'un appel avec un numéro que vous aviez déjà. Les mots prouvent que le portefeuille appartient à la voix que vous entendez\u00a0; ils ne peuvent pas prouver à qui est cette voix\u00a0: une voix peut s'imiter. Q21 n'a pas de service d'assistance, et personne au projet ne vérifie les portefeuilles.", "I know this person, and we are face to face or on a call to or from a number I already had": "Je connais cette personne, et nous sommes face à face ou en communication avec un numéro que j'avais déjà", "Nobody needs this code but you: not someone helping you, not the project, not a website, not a program that talks with you. Anyone who asks for it wants your funds. It is only ever typed on this computer: on the first screen of a new wallet, to restore it, and in the test below.": "Personne d'autre que vous n'a besoin de ce code\u00a0: ni une personne qui vous aide, ni le projet, ni un site, ni un programme qui discute avec vous. Quiconque vous le demande veut vos fonds. Il ne se tape que sur cet ordinateur\u00a0: au premier écran d'un nouveau portefeuille, pour le restaurer, et dans le test ci-dessous.", "No website can do this test. If any other page asks for your code, close it.": "Aucun site ne peut faire ce test. Si une autre page vous demande votre code, fermez-la.", "If this wallet's folder has ever been replaced by a copy since the channel opened, do not close alone: an old copy closed alone can lose the whole channel. If someone told you to close alone or to put back a copy, wait: nobody helping you needs either, and waiting is the safe choice.": "Si, depuis l'ouverture du canal, le dossier de ce portefeuille a déjà été remplacé par une copie, ne fermez pas seul\u00a0: une ancienne copie fermée seule peut perdre tout le canal. Si quelqu'un vous a dit de fermer seul ou de remettre une copie, attendez\u00a0: personne n'a besoin de cela pour vous aider, et attendre est le choix sûr.", "Not in your contacts. Compare the whole address with the person, group by group: a program can replace a copied address with one that starts and ends the same.": "Pas dans vos contacts. Comparez toute l'adresse avec la personne, groupe par groupe\u00a0: un programme peut remplacer une adresse copiée par une autre qui commence et finit pareil.", "You did not start this verification": "Vous n'avez pas lancé cette vérification", "Tick the box first, or choose Later.": "Cochez d'abord la case, ou choisissez «\u00a0Plus tard\u00a0».", "Take turns: each of you must hear words you did not read yourself.": "Lisez chacun à votre tour\u00a0: chacun doit entendre des mots qu'il n'a pas lus lui-même.", "Show": "Voir", "Another channel with this person": "Un autre canal avec cette personne", "The other side is not connected": "L'autre côté n'est pas connecté", "There are two ways to close this channel.": "Il y a deux façons de fermer ce canal.", "1. Wait for it to reconnect": "1. Attendre qu'il se reconnecte", "2. Close alone now": "2. Fermer seul maintenant", "I will wait": "J'attends", "Your share comes back only after the channel's safety delay.": "Votre part ne revient qu'après le délai de sécurité du canal.", "Stop using Tor": "Ne plus utiliser Tor", "Use Tor": "Utiliser Tor", "Tor is on, but no connection has gone through it yet: Tor is still connecting, or this network blocks it.": "Tor est activé, mais aucune connexion n'est encore passée par lui\u00a0: Tor se connecte encore, ou ce réseau le bloque.", "Tor will be used the next time the wallet starts.": "Tor sera utilisé au prochain lancement du portefeuille.", "Tor will no longer be used the next time the wallet starts.": "Tor ne sera plus utilisé au prochain lancement du portefeuille.", "Tor is on, but no connection could be made through it: is Tor (or Tor Browser) running?": "Tor est activé, mais aucune connexion n'a pu passer par lui\u00a0: Tor (ou Tor Browser) est-il lancé\u00a0?", "Your router did not open the port: your wallet stays a client.": "Votre box n'a pas ouvert l'accès\u00a0: votre portefeuille reste un simple client.", "Your router opened the port (NAT-PMP).": "Votre box a ouvert l'accès (NAT-PMP).", "Your router opened the port (UPnP).": "Votre box a ouvert l'accès (UPnP).", "Your router opened the port.": "Votre box a ouvert l'accès.", "Syncing": "Synchronisation", "Offline": "Hors connexion", "No bootstrap address: this node is not looking for anyone": "Aucune adresse de départ : ce nœud ne cherche personne", "The program contains no server address, and that is deliberate: an address hard-coded into distributed software would become a permanent dependency on whoever controls it. It is provided separately, in a file you can edit. Create q21-data/bootstrap.txt next to the program, add the line bootstrap.q21.dev:21121 to it, then restart. JOIN.md, which ships with the program, explains this step and how to add more entry points.": "Le programme ne contient l'adresse d'aucun serveur, et c'est voulu : une adresse gravée dans un logiciel distribué deviendrait une dépendance permanente envers celui qui la tient. Elle se donne à côté, dans un fichier que vous pouvez modifier. Créez q21-data/bootstrap.txt auprès du programme, écrivez-y la ligne bootstrap.q21.dev:21121, puis relancez. JOIN.md, livré avec le programme, détaille ce geste et la façon d'ajouter d'autres points d'entrée.", "Hide the mining addresses": "Ranger les adresses de minage", "Wallet": "Portefeuille", "Connecting…": "Connexion…", "Balance": "Solde", "Mine": "Miner", "Receive": "Recevoir", "Send": "Envoyer", "Network": "Réseau", "Activity": "Activité", "Info": "Infos", "Loading…": "Chargement…", "Details": "Détail", "Close": "Fermer", "Back": "Revenir", "All": "Tout", "Received": "Reçu", "Sent": "Envoyé", "Type": "Quoi", "Date": "Date", "Reference": "Référence", "Confirmations": "Confirmations", "Block": "Bloc n°", "Available": "Disponible", "Mining": "Minage", "Chain": "Chaîne", "Your blocks": "Vos blocs", "Your addresses": "Vos adresses", "The network": "Le réseau", "Your security": "Votre sécurité", "Your machine": "Votre machine", "Measuring…": "Mesure en cours…", "Node unreachable": "Nœud injoignable", "Unlock": "Déverrouiller", "New address": "Nouvelle adresse", "Show more": "Afficher les suivantes", "+ Add a recipient": "+ Ajouter un destinataire", "Review": "Vérifier", "Send now": "Envoyer définitivement", "Close the wallet": "Fermer le portefeuille", "Send Q21": "Envoyer du Q21", "Recipient address": "Adresse du destinataire", "Amount (Q21)": "Montant, en Q21", "Confirm the payment": "Confirmer l'envoi", "A payment is final": "Un envoi est définitif", "Your machine is not mining": "Votre machine ne cherche pas", "Mining searches for the next block. It uses all CPU cores.": "Le minage cherche le prochain bloc. Il utilise tous les cœurs.", "attempts per second": "tentatives par seconde", "Earned by mining": "Gagné en minant", "since launch, including immature rewards": "depuis le lancement — maturité comprise", "Blocks found": "Blocs trouvés", "Attempts": "Tentatives", "Network hash rate": "Puissance de calcul du réseau", "measured on your machine, live": "mesurée chez vous, en direct", "Computers connected to yours": "Ordinateurs reliés au vôtre", "your direct neighbors, not the whole network": "vos voisins directs, pas le réseau entier", "The backup code is your wallet": "Le code de sauvegarde est votre portefeuille", "The file on this disk is only a working copy.": "Le fichier sur ce disque n'est qu'une copie de travail.", "Two things you must never do": "Deux choses à ne jamais faire", "For developers": "Pour les développeurs", "Chain explorer": "Explorateur de la chaîne", "Access token required": "Jeton d'accès requis", "Catching up on chain history": "Récupération de l'historique de la chaîne", "Why part of the balance is immature": "Pourquoi une part du solde est immature", "Why you have several": "Pourquoi vous en avez plusieurs", "What your machine does when this switch is on": "Ce que fait votre machine quand ce bouton est allumé", "Testnet — the Q21 mined here have no value, and never will. Research software, not externally audited.": "Réseau d'essai — les Q21 qui s'y minent n'ont aucune valeur, et n'en auront jamais. Logiciel de recherche, non audité de l'extérieur.", "Turn mining on": "Activer le minage", "Turn mining off": "Arrêter le minage", "This node cannot mine": "Ce nœud ne peut pas miner", "Connected": "Connecté", "Shutting down…": "Fermeture…", "Confirm shutdown": "Confirmer la fermeture", "Click again to stop the wallet.": "Cliquez une seconde fois pour arrêter le portefeuille.", "Blocks verified": "Blocs vérifiés", "Latest block": "Dernier bloc", "Recipient": "Destinataire", "Awaiting maturity": "En attente de maturité", "State commitment": "Empreinte de l'état", "Waiting for a computer to ask for the chain": "En attente d'un ordinateur à qui demander la chaîne", "Mining rate over the last few minutes": "Débit de minage des dernières minutes", "It uses all available cores.": "Elle utilise tous les cœurs disponibles.", "No recipient address.": "Aucune adresse de destination.", "Each amount must be greater than zero.": "Chaque montant doit être strictement positif.", "Invalid fee. Expected a number in Q21, with at most eight decimal places.": "Frais illisibles. Attendu : un nombre en Q21, huit décimales au maximum.", "The node requires a token. The launcher normally passes it in the address fragment; if you opened this page manually, enter the token given to": "Le nœud exige un jeton. Il est normalement transmis par le lanceur dans le fragment de l'adresse\u00a0; si vous avez ouvert cette page à la main, saisissez ici le jeton passé à", "If you have just restored a wallet": "Si vous venez de restaurer un portefeuille", ", your funds will reappear at the end of this step: they are in the chain, and your machine has not read them yet. The displayed balance is incomplete until then.": ", vos fonds réapparaîtront à la fin de cette étape\u00a0: ils sont dans la chaîne, et votre machine ne les a pas encore lus. Le solde affiché est incomplet jusque-là.", "A mining reward can only be spent after a long maturity period. Until it has elapsed, the amount exists and belongs to you, but no transaction can spend it. It is counted separately rather than folded into a total that would be wrong.": "Une récompense de minage n'est dépensable qu'après un long délai de maturation. Tant qu'il n'est pas écoulé, la somme existe, elle vous appartient, mais aucune transaction ne peut la dépenser. Elle est comptée séparément plutôt que fondue dans un total qui serait faux.", "It searches a two-gigabyte table in memory, hundreds of thousands of times per second, looking for a value that meets the current difficulty. It is a lottery: you do not win every time, and you win more often the faster you search.": "Elle fouille une table de deux gigaoctets en mémoire, des centaines de milliers de fois par seconde, à la recherche d'une valeur qui satisfasse la difficulté du moment. C'est une loterie\u00a0: on ne gagne pas à tous les coups, on gagne d'autant plus souvent qu'on cherche vite.", "The reward for a block found is paid to an address in this wallet. It can only be spent after the maturity period.": "La récompense d'un bloc trouvé est versée à une adresse de ce portefeuille. Elle n'est dépensable qu'après le délai de maturation.", "built": "fabriquées", "derivation": "dériver", "Why we don't tell you “how many miners”": "Pourquoi on ne vous dit pas «\u00a0combien de mineurs\u00a0»", "Because nobody can know, and a made-up figure would be worse than no figure at all. A miner does not announce itself: it just produces blocks. Nothing distinguishes a thousand machines from one person who owns a thousand.": "Parce que personne ne peut le savoir, et qu'un chiffre inventé serait pire que pas de chiffre. Un mineur ne s'annonce pas\u00a0: il pose des blocs. Rien ne distingue mille machines d'une personne qui en possède mille.", "And Q21 makes counting even harder, on purpose: your wallet uses": "Et Q21 rend le comptage encore plus impossible, volontairement\u00a0: votre portefeuille utilise", "a different address for each reward": "une adresse différente pour chaque récompense", ", so that your earnings cannot be linked together. Counting miner addresses would amount to counting blocks.": ", pour qu'on ne puisse pas relier vos gains entre eux. Compter les adresses de mineurs reviendrait donc à compter les blocs.", "What can be measured, on the other hand, cannot be faked:": "Ce qui se mesure, en revanche, ne se truque pas\u00a0:", "the work actually spent": "le travail réellement dépensé", ". It can be read from the difficulty, which adjusts so that a block is found every two minutes. Compared with what": ". Il se lit dans la difficulté, qui s'ajuste pour qu'un bloc tombe toutes les deux minutes. Comparé à ce que fait", "your": "votre", "machine does, it gives your share, shown above.": "machine, il donne la part qu'elle représente, indiquée ci-dessus.", "passphrase": "phrase secrète", "This wallet's signatures rest on ML-DSA, the lattice-based scheme standardized by NIST in 2024 as FIPS 204. Q21 uses the strongest parameter set, ML-DSA-87, whose target security matches level 5 — on the order of AES-256.": "Les signatures de ce portefeuille reposent sur ML-DSA, le schéma à réseaux euclidiens normalisé par le NIST en 2024 sous le nom FIPS\u00a0204. Q21 retient le paramétrage le plus élevé, ML-DSA-87, dont la sécurité visée correspond au niveau\u00a05 — de l'ordre d'AES-256.", "This is what sets the project apart. The ECDSA signatures that protect most chains today fall to Shor's algorithm as soon as a large enough quantum computer exists; these rest on no problem that Shor's algorithm solves. The price shows in the figures above: a 2,592-byte public key and a 4,627-byte signature, where ECDSA needs a few dozen bytes.": "C'est le point qui distingue ce projet. Les signatures ECDSA que protègent aujourd'hui la plupart des chaînes tombent devant l'algorithme de Shor dès qu'une machine quantique suffisante existe\u00a0; celles-ci ne reposent sur aucun problème que Shor résout. Le prix se lit dans les chiffres ci-dessus\u00a0: une clef publique de 2\u00a0592 octets, une signature de 4\u00a0627 octets, là où ECDSA tient en quelques dizaines.", "The core does not implement this scheme itself: writing your own lattice-based signature would be professional malpractice. It plugs in an existing, widely used implementation, which has not yet had a formal external audit.": "Le noyau n'implémente pas lui-même ce schéma\u00a0: écrire soi-même une signature à réseaux euclidiens est une faute professionnelle. Il branche une implémentation existante et largement utilisée, qui n'a pas encore fait l'objet d'un audit externe formel.", "The node serves a JSON-RPC API at": "Le nœud sert une API JSON-RPC sur", "lists the methods. The session access token is sent as": "énumère les méthodes. Le jeton d'accès de la session s'envoie en", "; it never leaves this page. Nothing else is written to the browser except the token and the language choice, both cleared when the tab closes. The explorer and the wallet are served by the same process, on the same port, with no external resource.": "; il ne quitte jamais cette page. Rien d'autre n'est écrit dans le navigateur que lui et le choix de langue, tous deux effacés à la fermeture de l'onglet. L'explorateur et le portefeuille sont servis par le même processus, sur le même port, sans aucune ressource externe.", "This wallet is served by a node running in the window the launcher opened. This button asks it to shut down cleanly: it writes out the mempool, the state snapshot and the wallet, then exits.": "Ce portefeuille est servi par un nœud qui tourne dans la fenêtre ouverte par le lanceur. Ce bouton lui demande de s'arrêter proprement\u00a0: il écrit le réservoir de transactions en attente, l'instantané de l'état et le portefeuille, puis rend la main.", "This is the recommended way to stop. Closing the launcher window also works.": "C'est la façon recommandée d'arrêter. Fermer la fenêtre du lanceur fonctionne aussi.", "works too, but Windows then asks its own question — “Terminate batch job (Y/N)?”: answer": "fonctionne également, mais Windows pose alors sa propre question — «\u00a0Terminer le programme de commandes (O/N)\u00a0?\u00a0»\u00a0: répondez", "; everything has already been saved by then.": ", tout est déjà enregistré à ce moment-là.", "— everything your node has verified, browsable without trusting anyone.": "— tout ce que votre nœud a vérifié, consultable sans faire confiance à personne.", "Copy": "Copier", "copy": "copier", "Save": "Enregistrer", "Name": "Nommer", "Rename": "Renommer", "unnamed": "sans nom", "used": "servie", "Full history": "Historique complet", "Q21 issued to date": "Q21 créés à ce jour", "Signature scheme": "Schéma de signature", "Unspent outputs": "Sommes non dépensées", "Total held": "Total détenu", "available and pending combined": "disponible et en attente réunis", "across the whole chain, all holders combined": "sur toute la chaîne, tous porteurs confondus", "Mining requires a wallet: without one, the reward would go nowhere.": "Miner demande un portefeuille : sans lui, la récompense n'irait nulle part.", "testnet": "réseau d'essai", "mining": "minage", "attempts/s": "tentatives/s", "Wallet closed": "Portefeuille fermé", "The amount must be greater than zero.": "Le montant doit être strictement positif.", "The fee cannot be negative.": "Les frais ne peuvent pas être négatifs.", "Invalid amount. Expected a number in Q21, with at most eight decimal places.": "Montant illisible. Attendu : un nombre en Q21, huit décimales au maximum.", "An additional amount is invalid. Expected a number in Q21.": "Un montant supplémentaire est illisible. Attendu : un nombre en Q21.", "An additional recipient has no address. Remove the row or fill it in.": "Un destinataire supplémentaire est sans adresse. Retirez la ligne ou remplissez-la.", "the network cannot be measured yet": "le réseau n'est pas encore mesurable", "at this rate, you produce most of the recent blocks": "à ce rythme, vous produisez l'essentiel des blocs récents", "resistant to quantum computers — see below": "résistant à l'ordinateur quantique — voir ci-dessous", "a unique fingerprint of all the money in existence: two nodes at the same height show the same value — your proof that you are on the real chain, without trusting anyone": "une signature unique de tout l'argent qui existe : deux nœuds à la même hauteur l'affichent identique — votre preuve d'être sur la vraie chaîne, sans faire confiance à personne", "incomplete figure, see the warning above": "chiffre incomplet, voir l'avertissement ci-dessus", "turn mining on to see your share": "allumez le minage pour vous situer", "measuring speed": "vitesse en cours de mesure", "time left unknown": "durée inconnue", "stopped": "à l'arrêt", "· no computer reachable": "· aucun ordinateur joignable", "the browser blocked copying": "copie refusée par le navigateur", "copied": "copié", "access token missing or rejected": "jeton d'accès manquant ou refusé", "Your machine is looking for a block": "Votre machine cherche un bloc", "Q21 — wallet": "Q21 — portefeuille", "Wallet sections": "Sections du portefeuille", "access token": "jeton d'accès", "a name, a number (#12) or part of an address": "un nom, un numéro (#12) ou un morceau d'adresse", "Also show the mining addresses": "Afficher aussi les adresses de minage", "the wallet starts.": "du portefeuille.", "Show only": "Ne montrer que", "who or what it is for — visible only to you": "pour qui, ou pourquoi — visible de vous seul", "received": "reçu", "sent": "sorti", "Amounts sent incomplete": "Sommes sorties incomplètes", "For at least one payment, the coin spent predates the window examined: its value was not found, so the amount sent cannot be established. These amounts are shown preceded by “≥” — a minimum, not a fact.": "Pour au moins un envoi, la pièce ouverte est antérieure à la fenêtre examinée\u00a0: sa valeur n'a pas été retrouvée, et la somme sortie ne peut donc pas être établie. Ces montants s'affichent précédés de «\u00a0≥\u00a0» — un minimum, pas un fait.", "Program version": "Version du programme", "the one you are running — compare it with the version announced in the release": "celle que vous exécutez — à comparer à la version annoncée par la livraison", "Single-use address": "Adresse à usage unique", "Reuse": "Réutilisation", "Scheme": "Schéma", "Requesting…": "Demande en cours…", "Address not created": "Adresse non créée", "Payment not prepared": "Envoi non préparé", "Address of another recipient": "Adresse d'un autre destinataire", "Remove": "Retirer", "Amount": "Montant", "Fee": "Frais", "Total debited": "Débité au total", "Balance after": "Solde après", "not confirmed yet": "pas encore confirmé", "Follow this transaction in the explorer": "Suivre cette transaction dans l'explorateur", "Reference:": "Référence :", "Payment rejected": "Envoi refusé", "No funds have moved.": "Aucun fonds n'a bougé.", "Sending…": "Envoi…", "pending": "en attente", "Partial history": "Historique partiel", "Your funds are not lost": "Vos fonds ne sont pas perdus", ": the balance is still correct. Close and reopen the wallet: it will request these blocks from the network again.": ": le solde reste juste. Fermez puis rouvrez le portefeuille\u00a0: il redemandera ces blocs au réseau.", "History unavailable": "Historique indisponible", "No address derived yet. The button above creates one.": "Aucune adresse pour l'instant. Le bouton ci-dessus en crée une.", "Nothing yet. Your first movements will appear here — receive Q21 from the Receive tab, or find a block from the Mine tab.": "Rien pour l'instant. Vos premiers mouvements apparaîtront ici — recevez du Q21 depuis l'onglet Recevoir, ou trouvez un bloc depuis l'onglet Miner.", "mining rewards: they belong to you, but cannot be used yet": "récompenses de minage : elles vous appartiennent, mais ne sont pas encore utilisables", "No block found yet. It is a lottery: the switch above buys attempts, and luck decides when.": "Aucun bloc trouvé pour l'instant. C'est une loterie : le bouton ci-dessus achète des tentatives, la chance décide du moment.", "Not enough blocks yet to measure anything. At least two are needed, spread out in time.": "Pas encore assez de blocs pour mesurer quoi que ce soit. Il en faut au moins deux, séparés dans le temps.", "The node has saved its state and stopped. You can close this tab; the black window will close by itself.": "Le nœud a écrit son état et s'est arrêté. Vous pouvez fermer cet onglet ; la fenêtre noire se referme d'elle-même.", "This link has already been used, or has expired. Start the wallet again to get a new one.": "Ce lien a déjà servi, ou a expiré. Relancez le portefeuille pour en obtenir un neuf.", "Could not reach the node: access token missing or rejected": "Impossible d'interroger le nœud : jeton d'accès manquant ou refusé", "Y": "O", "outgoing": "envoi", "incoming": "réception", "No movement of this type in the history searched.": "Aucun mouvement de ce type dans l'historique parcouru.", "Your address": "Votre adresse", "Which address should I give?": "Quelle adresse donner\u00a0?", "Copy the address": "Copier l'adresse", "See it in the explorer": "La voir dans l'explorateur", "Explorer": "Explorateur", "The “New address” button below creates one.": "Le bouton «\u00a0Nouvelle adresse\u00a0» ci-dessous en crée une.", "Show older movements": "Afficher les mouvements plus anciens", "INCOMPLETE history: the body of some blocks of the active chain could not be read, and what they contained does not appear here. This is not a loss of funds - the balance itself stays correct. Restart the node: it will request these blocks from the network again.": "Historique INCOMPLET\u00a0: le contenu de certains blocs de la chaîne active n'a pas pu être lu, et ce qu'ils contenaient n'apparaît pas ici. Ce n'est pas une perte de fonds\u00a0: le solde, lui, reste exact. Relancez le nœud\u00a0: il redemandera ces blocs au réseau.", "Full history: the address index covers the whole chain.": "Historique complet\u00a0: l'index d'adresses couvre toute la chaîne.", "Full history: the search went all the way back to genesis.": "Historique complet\u00a0: la recherche est remontée jusqu'au bloc de genèse.", "Partial history. This node has no index by address: the search stops at the height shown.": "Historique partiel. Ce nœud n'a pas d'index d'adresses\u00a0: la recherche s'arrête à la hauteur indiquée.", "Gather my small coins": "Regrouper mes petites pièces", "One transaction gathers up to a hundred of your smallest coins into a single one, paid to yourself. After the next block, send again; if the amount still needs too many coins, gather once more.": "Une transaction regroupe jusqu'à cent de vos plus petites pièces en une seule, payée à vous-même. Après le prochain bloc, renvoyez le paiement\u00a0; si le montant demande encore trop de pièces, regroupez une fois de plus.", "Gathering…": "Regroupement…", "Wait for the next block — about two minutes — then send your payment again.": "Attendez le prochain bloc — environ deux minutes — puis renvoyez votre paiement.", "The coins could not be gathered: ": "Les pièces n'ont pas pu être regroupées\u00a0: ", "Channels": "Canaux", "Payment channels": "Canaux de paiement", "Peer": "Pair", "Capacity": "Capacité", "Arriving": "En arrivée", "opening": "ouverture en cours", "waiting for confirmations": "en attente de confirmations", "open": "ouvert", "closing": "fermeture en cours", "funds returning after a delay": "fonds en retour après un délai", "closed: the peer cheated and lost its share": "fermé\u00a0: l'autre côté a triché et perdu sa part", "closed": "fermé", "payment settling": "paiement en cours", "not connected": "non connecté", "Pay": "Payer", "The wallet is shutting down: nothing new leaves it. Try again once it has restarted.": "Le portefeuille est en cours de fermeture\u00a0: plus rien de nouveau n'en sort. Réessayez une fois qu'il aura redémarré.", "Payment channels are not active on this network yet.": "Les canaux de paiement ne sont pas encore actifs sur ce réseau.", "This node does not run payment channels.": "Ce nœud ne fait pas fonctionner de canaux de paiement.", "A payment is already in flight in this channel. Wait a few seconds for it to settle, then pay again.": "Un paiement est déjà en cours dans ce canal. Attendez quelques secondes qu'il aboutisse, puis payez de nouveau.", "Your balance in this channel is too low for this amount.": "Votre solde dans ce canal est trop bas pour ce montant.", "Your available balance is too low for this channel and its funding fee.": "Votre solde disponible est trop bas pour ce canal et ses frais d'ouverture.", "This channel is reconnecting to its peer. Try again in a few seconds.": "Ce canal se reconnecte à l'autre portefeuille. Réessayez dans quelques secondes.", "This channel is not open: it can no longer carry payments.": "Ce canal n'est pas ouvert\u00a0: il ne peut plus transporter de paiements.", "The node already has as many channels in progress as it allows. Wait for one to open, or close one.": "Le nœud a déjà autant de canaux en cours qu'il en accepte. Attendez qu'un canal s'ouvre, ou fermez-en un.", "This channel no longer exists on the node.": "Ce canal n'existe plus sur le nœud.", "Could not reach the node. Is the wallet still running?": "Impossible de joindre le nœud. Le portefeuille tourne-t-il encore\u00a0?", "Payment channels are not active yet": "Les canaux de paiement ne sont pas encore actifs", "No activation block has been set for this network yet.": "Aucun bloc d'activation n'a encore été fixé pour ce réseau.", "Nothing to do until then: this tab offers channels by itself once they are active.": "Rien à faire d'ici là\u00a0: cet onglet proposera les canaux de lui-même dès qu'ils seront actifs.", "If the peer disappears, your funds stay recoverable: closing without it returns them after a delay.": "Si l'autre personne disparaît, vos fonds restent récupérables\u00a0: une fermeture sans elle vous les rend après un délai.", "Channels unavailable": "Canaux indisponibles", "Channel not prepared": "Canal non préparé", "Invalid capacity. Expected a number in Q21, with at most eight decimal places.": "Capacité illisible. Attendu\u00a0: un nombre en Q21, huit décimales au maximum.", "The capacity must be greater than zero.": "La capacité doit être strictement positive.", "Funding fee, on the chain": "Frais d'ouverture, sur la chaîne", "Locked in the channel": "Bloqué dans le canal", "Opening…": "Ouverture…", "✓ Opening requested": "✓ Ouverture demandée", "Channel not opened": "Canal non ouvert", "Close without the peer…": "Fermer sans l'autre…", "A channel payment is final": "Un paiement dans un canal est définitif", "It reaches the peer at once, with no fee, and cannot be taken back once settled. Re-read the amount: it is the only check you have left.": "Il arrive aussitôt chez l'autre personne, sans frais, et ne peut plus être repris. Relisez bien le montant.", "Left in the channel": "Reste dans le canal", "Pay now": "Payer définitivement", "Closing fee": "Frais de fermeture", "Your balance in the channel": "Votre solde dans le canal", "Close the channel": "Fermer le canal", "Closing ends the channel": "Fermer met fin au canal", "Both balances go back to the chain in one transaction agreed with the peer. Your share joins your available balance once a block confirms it, about two minutes later: a closing agreed with the peer has no delay.": "Les deux soldes reviennent sur la chaîne en une transaction convenue ensemble. Votre part rejoint votre solde disponible au prochain bloc, environ deux minutes plus tard\u00a0: une fermeture d'un commun accord n'a pas de délai.", "Close now": "Fermer maintenant", "Close without the peer": "Fermer sans l'autre", "Use this only if the peer is gone": "À n'utiliser que si l'autre portefeuille a disparu", "Your node puts the latest state of the channel on the chain by itself. The peer's share goes back to it; yours comes back once the delay has passed.": "Votre portefeuille publie seul le dernier état du canal sur la chaîne. La part de l'autre lui revient\u00a0; la vôtre revient une fois le délai écoulé.", "Paying…": "Paiement…", "✓ Payment settled": "✓ Paiement réglé", "It reached the peer at once, and can no longer be undone.": "Il est arrivé aussitôt chez l'autre personne, et ne peut plus être annulé.", "Payment pending": "Paiement en attente", "The peer went offline during the payment. It completes on its own when the peer reconnects.": "L'autre portefeuille s'est déconnecté pendant le paiement. Le paiement aboutira tout seul quand il se reconnectera.", "The peer has not confirmed it yet. It completes on its own, even after a reconnection: the balances above show it once it does.": "L'autre portefeuille ne l'a pas encore confirmé. Il aboutira tout seul, même après une reconnexion\u00a0: les soldes ci-dessus le montreront alors.", "Closing…": "Fermeture…", "The peer went offline during the closing. It completes on its own when the peer reconnects.": "L'autre portefeuille s'est déconnecté pendant la fermeture. Elle aboutira toute seule quand il se reconnectera.", "✓ Closing requested": "✓ Fermeture demandée", "Payment not made": "Paiement non effectué", "Channel not closed": "Canal non fermé", "Channel": "Canal", "Not a verified contact": "Contact non vérifié", "Contacts": "Contacts", "Your name for this contact": "Votre nom pour ce contact", "Found by": "Trouvé par", "Their registered name": "Son nom enregistré", "Their identity address": "Son adresse d'identité", "Add": "Ajouter", "My identity": "Mon identité", "Check": "Vérifier", "closed · funds returned": "fermé · fonds rendus", "✓ verified": "✓ vérifié", "not verified": "non vérifié", "connected": "connecté", "Verify": "Vérifier", "Connect": "Connecter", "Confirm the removal": "Confirmer la suppression", "Contact": "Contact", "Contact not added": "Contact non ajouté", "✓ Contact added": "✓ Contact ajouté", "Verify it with words read aloud before paying it: until then, nothing proves who holds this identity.": "Vérifiez-le avec des mots lus à voix haute avant de le payer\u00a0: d'ici là, rien ne prouve qui détient cette identité.", "Four words are enough between people who know each other's voice; take six for a large amount or someone you have never heard.": "Quatre mots suffisent entre personnes qui connaissent la voix l'une de l'autre\u00a0; prenez-en six pour un gros montant ou quelqu'un que vous n'avez jamais entendu.", "4 words": "4 mots", "6 words": "6 mots", "✓ Connected": "✓ Connecté", "Calling this contact…": "Appel de ce contact…", "Looking for this contact…": "Recherche de ce contact…", "Verification started": "Vérification lancée", "registered": "enregistré", "Name not checked": "Nom non vérifié", "Enter the name you want.": "Saisissez le nom souhaité.", "Names are not open yet": "Les noms ne sont pas encore ouverts", "No opening block has been set for this network yet.": "Aucun bloc d'ouverture n'a encore été fixé pour ce réseau.", "Name taken": "Nom déjà pris", "This name is already taken.": "Ce nom est déjà pris.", "Name too close to another": "Nom trop proche d'un autre", "It could be mistaken for a name already registered:": "Il pourrait être confondu avec un nom déjà enregistré\u00a0:", "The price is destroyed": "Le prix est détruit", "Registering takes two transactions, confirmed in the next blocks.": "L'enregistrement prend deux transactions, confirmées dans les prochains blocs.", "Name to register": "Nom à enregistrer", "Price, destroyed": "Prix, détruit", "Network fee": "Frais de réseau", "Register for good": "Enregistrer définitivement", "✓ Registration sent": "✓ Enregistrement envoyé", "The name shows as registered once a block confirms it, usually within a few minutes.": "Le nom apparaît comme enregistré dès qu'un bloc le confirme, en général en quelques minutes.", "With": "Avec", "The words did not match": "Les mots ne correspondaient pas", "Do not pay this peer: someone may stand between the two of you. No other verification is accepted on this connection until it reconnects.": "Ne payez pas ce portefeuille\u00a0: quelqu'un se trouve peut-être entre vous deux. Aucune autre vérification n'est acceptée sur cette connexion avant qu'elle se reconnecte.", "Hide": "Masquer", "waiting": "en attente", "Verification under way": "Vérification en cours", "The two wallets are drawing the words together. They appear here within a few seconds.": "Les deux portefeuilles tirent les mots ensemble. Ils apparaissent ici d'ici quelques secondes.", "Read these words aloud": "Lisez ces mots à voix haute", "Both screens must show the same words, in the same order, in the same language. Read them to each other by phone or face to face.": "Les deux écrans doivent afficher les mêmes mots, dans le même ordre, dans la même langue. Lisez-les-vous l'un à l'autre, par téléphone ou en face à face.", "The words differ": "Les mots diffèrent", "The words match": "Les mots correspondent", "Not saved": "Non enregistré", "Give this contact a name: the one you will see.": "Donnez un nom à ce contact\u00a0: celui que vous verrez.", "✓ Contact verified": "✓ Contact vérifié", "Payments to this contact no longer ask for the extra tick.": "Les paiements à ce contact ne demandent plus la case supplémentaire.", "This name is too close to a name already registered: it could be mistaken for it.": "Ce nom est trop proche d'un nom déjà enregistré\u00a0: on pourrait les confondre.", "This wallet already holds three names, the most allowed.": "Ce portefeuille détient déjà trois noms, le maximum autorisé.", "Names are not open on this network yet.": "Les noms ne sont pas encore ouverts sur ce réseau.", "Not a valid name: 3 to 30 characters, lowercase letters, digits and hyphens, the hyphen neither first nor last.": "Nom invalide\u00a0: 3 à 30 caractères, lettres minuscules, chiffres et tirets, le tiret ni en premier ni en dernier.", "No one has registered this name.": "Personne n'a enregistré ce nom.", "This is your own wallet.": "C'est votre propre portefeuille.", "This contact is not connected. Connect it first.": "Ce contact n'est pas connecté. Connectez-le d'abord.", "This contact runs an older version, which cannot verify contacts.": "Ce contact utilise une version plus ancienne, qui ne sait pas vérifier les contacts.", "None of your peers knows where this contact listens yet. Try again in a minute.": "Personne sur le réseau ne sait encore où joindre ce contact. Réessayez dans une minute.", "A verification is already under way with this contact.": "Une vérification est déjà en cours avec ce contact.", "Your available balance is too low for the price and its fee.": "Votre solde disponible est trop faible pour le prix et ses frais.", "The name they registered on the chain. The contact is pinned to the key that owns it, for good.": "Le nom qu'il a enregistré sur la chaîne. Le contact est lié pour toujours à la clé qui le détient.", "A peer connected right now, by the key its session proved.": "Un portefeuille connecté en ce moment, reconnu par sa clé.", "No connected peer to add: every connected peer is already a contact, or none is connected.": "Aucun portefeuille connecté à ajouter\u00a0: tous sont déjà dans vos contacts, ou aucun n'est connecté.", "The identity address they gave you, starting with the network's prefix.": "L'adresse d'identité qu'il vous a donnée, qui commence par le préfixe du réseau.", "Enter the name they registered.": "Saisissez le nom qu'il a enregistré.", "Choose a connected peer.": "Choisissez un portefeuille connecté.", "Enter their identity address.": "Saisissez son adresse d'identité.", "Contact not removed": "Contact non retiré", "Contact not connected": "Contact non connecté", "Verification not started": "Vérification non lancée", "Registering…": "Enregistrement…", "Name not registered": "Nom non enregistré", "a peer": "un portefeuille", "via Tor": "via Tor", "No peer connected: this node cannot know whether it is up to date.": "Aucun ordinateur du réseau connecté\u00a0: ce portefeuille ne peut pas savoir s'il est à jour.", "Up to date with the known peers.": "À jour avec le réseau.", "Synchronization in progress. The balances shown are incomplete.": "Synchronisation en cours. Les soldes affichés sont incomplets.", "name registration": "enregistrement de nom", "to my identity address": "vers mon adresse d'identité", "Funds on your identity address": "Des fonds sur votre adresse d'identité", "On the identity address": "Sur l'adresse d'identité", "They do not count in your balance. The next name you register uses them first; or bring them back now, less a network fee.": "Ils ne comptent pas dans votre solde. Le prochain nom que vous enregistrez les utilise en premier\u00a0; ou rapatriez-les maintenant, moins des frais de réseau.", "Bring them back to my balance": "Les rapatrier dans mon solde", "✓ On its way back": "✓ En cours de rapatriement", "It joins your balance once a block confirms it.": "Ils rejoignent votre solde dès qu'un bloc le confirme.", "Not brought back": "Non rapatrié", "Nothing is left on your identity address.": "Il ne reste rien sur votre adresse d'identité.", "What is left on your identity address is smaller than the fee to bring it back.": "Ce qui reste sur votre adresse d'identité est inférieur aux frais pour le rapatrier.", "Find someone by their name": "Trouvez quelqu'un par son nom", "Check together with words read aloud": "Vérifiez ensemble avec des mots lus à voix haute", "Pay in a second": "Payez en une seconde", "Search": "Chercher", "their name": "son nom", "Amount to set aside (Q21)": "Montant à réserver, en Q21", "You can send": "Vous pouvez envoyer", "They can send": "Il peut vous envoyer", "Set aside": "Mis de côté", "Archives": "Archives", "State": "État", "My name": "Mon nom", "Other ways to add someone": "Autres façons d'ajouter quelqu'un", "Check with words": "Vérifier avec des mots", "Type the name they gave you.": "Tapez le nom qu'on vous a donné.", "Being registered": "En cours d'enregistrement", "This name is being registered right now. Try again in a few minutes.": "Ce nom est en train d'être enregistré. Réessayez dans quelques minutes.", "Not found": "Introuvable", "No one has registered this name. Check the spelling with them.": "Personne n'a enregistré ce nom. Vérifiez l'orthographe avec la personne.", "Registered on the chain": "Enregistré sur la chaîne", "This is your own name.": "C'est votre propre nom.", "Add to my contacts": "Ajouter à mes contacts", "Next: connect, then make sure it is really them with words read aloud.": "Ensuite\u00a0: connectez-vous, puis assurez-vous que c'est bien lui avec des mots lus à voix haute.", "The words appear on both screens within a few seconds, in a box that stays in view.": "Les mots s'affichent sur les deux écrans en quelques secondes, dans un cadre qui reste visible.", "My identity address": "Mon adresse d'identité", "The long form of your names, for those who add you without them. It is not an address to pay: funds sent to it do not show in your balance.": "La forme longue de vos noms, pour qui vous ajoute sans eux. Ce n'est pas une adresse de paiement\u00a0: les fonds qui y sont envoyés n'apparaissent pas dans votre solde.", "Change, in grey": "La monnaie, en gris", "A payment almost never spends a coin of the exact size: the wallet spends a bigger one, and the difference comes back to it as change, like a bill handed back. On a payment, the grey amount under Received is that change: your own money coming back, not money received. Sent is what actually left the wallet, fee included.": "Un paiement ne dépense presque jamais une pièce de la taille exacte\u00a0: le portefeuille en dépense une plus grosse, et la différence lui revient en monnaie, comme un billet qu'on vous rend. Sur un paiement, le montant gris sous Reçu est cette monnaie\u00a0: votre propre argent qui revient, pas un gain. Envoyé, c'est ce qui a vraiment quitté le portefeuille, frais compris.", "change back": "monnaie rendue", "Later": "Plus tard", "Private channel": "Canal privé", "Pay the people close to you in a second, almost without fees.": "Payez vos proches en une seconde, presque sans frais.", "My names": "Mes noms", "Your name": "Votre nom", "Funds set aside for this channel": "Fonds mis de côté pour ce canal", "Open the channel": "Ouvrir le canal", "All my channels": "Tous mes canaux", "Every channel in use, also with peers who are not in your contacts.": "Tous les canaux en cours, y compris avec des portefeuilles qui ne sont pas dans vos contacts.", "Month": "Mois", "Year": "Année", "Closed on": "Fermé le", "Put in": "Placé", "Paid or received": "Payé ou reçu", "Came back": "Revenu", "Closed channels, kept for good. Their funds are back in your balance; each close also shows in the Activity.": "Les canaux fermés, conservés pour toujours. Leurs fonds sont revenus dans votre solde ; chaque fermeture figure aussi dans l'Activité.", "What is a private channel?": "Qu'est-ce qu'un canal privé ?", "Opening fee": "Frais d'ouverture", "Ready after": "Prêt après", "This copy of the wallet is older than the channel": "Cette copie du portefeuille est plus ancienne que le canal", "It was probably restored from an older backup. Nothing can be paid or closed from it: that would risk your funds.": "Elle a sans doute été restaurée depuis une sauvegarde plus ancienne. Rien ne peut être payé ni fermé depuis cette copie : cela mettrait vos fonds en danger.", "Reconnecting with the other side: payments resume in a few seconds.": "Reconnexion avec l'autre côté : les paiements reprennent dans quelques secondes.", "They can send you": "Peut vous envoyer", "In the channel": "Placé dans le canal", "If the closing was interrupted by a lost connection, this finishes it.": "Si la fermeture a été interrompue par une connexion perdue, ceci la termine.", "Then it moves to the Archives, below.": "Ensuite, il passe dans les Archives, plus bas.", "This contact cannot be reached right now: their wallet must be open.": "Ce contact n'est pas joignable pour l'instant : son portefeuille doit être ouvert.", "Is it really them? Call them, or meet them: both screens show the same words. Read them to each other, then say whether they match.": "Est-ce bien cette personne ? Appelez-la, ou retrouvez-la : les deux écrans affichent les mêmes mots. Lisez-les-vous, puis dites s'ils sont identiques.", "Never compare them by a message sent from this computer. Four words are enough between people who know each other's voice; take six for a large amount or someone you have never heard.": "Ne les comparez jamais par un message envoyé depuis cet ordinateur. Quatre mots suffisent entre personnes qui connaissent la voix l'une de l'autre ; prenez-en six pour un gros montant ou quelqu'un que vous n'avez jamais entendu.", "The connection with this contact is not ready for a channel yet. Try again in a few seconds.": "La connexion avec ce contact n'est pas encore prête pour un canal. Réessayez dans quelques secondes.", "How much to set aside? It is the most you can send them; what you do not send comes back to you when the channel closes.": "Combien mettre de côté ? C'est le maximum que vous pourrez lui envoyer ; ce que vous n'envoyez pas vous revient à la fermeture du canal.", "Choose a contact, or find someone by their name: a channel opens with a person you have checked.": "Choisissez un contact, ou trouvez quelqu'un par son nom : un canal s'ouvre avec une personne que vous avez vérifiée.", "Remove this contact": "Retirer ce contact", "In this channel": "Dans ce canal", "No payment yet.": "Aucun paiement pour l'instant.", "you paid": "vous avez payé", "you received": "vous avez reçu", "All months": "Tous les mois", "All years": "Toutes les années", "No channel closed in this period.": "Aucun canal fermé sur cette période.", "No closed channel yet.": "Aucun canal fermé pour l'instant.", "To": "À", "Closing fee, high so that it gets through": "Frais de fermeture, élevés pour qu'elle passe", "paid by the side that opened the channel": "payés par le côté qui a ouvert le canal", "A closing agreed with the peer is faster and costs less: if it may come back, wait for it.": "Une fermeture d'un commun accord est plus rapide et coûte moins\u00a0: si l'autre peut revenir, attendez-le.", "to verify": "à vérifier", "no channel": "pas de canal", "No contact yet. Find someone by their name, then check with them that it is really them.": "Aucun contact pour l'instant. Trouvez quelqu'un par son nom, puis vérifiez avec lui que c'est bien lui.", "Already in your contacts.": "Déjà dans vos contacts.", "+ Create my name": "+ Créer mon nom", "+ Another name": "+ Un autre nom", "Bring them back to my balance…": "Les ramener dans mon solde…", "Back to your balance": "Retour dans votre solde", "Bring them back": "Les ramener", "This copy of the wallet is older than the channel: nothing can be paid or closed from it. The other side closes the channel, and your share comes back by itself.": "Cette copie du portefeuille est plus ancienne que le canal : rien ne peut être payé ni fermé depuis elle. L'autre côté ferme le canal, et votre part revient d'elle-même.", "The network fee rose since you confirmed it: nothing was sent. Check the new fee, then confirm again.": "Les frais de réseau ont augmenté depuis votre confirmation : rien n'a été envoyé. Vérifiez les nouveaux frais, puis confirmez à nouveau.", "Closed without the other side: your share comes back after the safety delay. Nothing to do.": "Fermé sans l'autre côté : votre part revient après le délai de sécurité. Rien à faire.", "The other side broadcast an old state of the channel: the whole channel comes back to you once this is confirmed.": "L'autre côté a diffusé un ancien état du canal : la totalité du canal vous revient une fois ceci confirmé.", "The channel is closing. Your share comes back to your balance by itself: nothing to do.": "Le canal se ferme. Votre part revient d'elle-même dans votre solde : rien à faire.", "Closing in progress": "Fermeture en cours", "Open a private channel": "Ouvrir un canal privé", "Open this wallet regularly while the channel is open: it checks that the other side plays fair.": "Ouvrez ce portefeuille régulièrement tant que le canal est ouvert : il vérifie que l'autre côté joue franc jeu.", "This copy of the wallet is older than the channel: nothing can be paid from it.": "Cette copie du portefeuille est plus ancienne que le canal : rien ne peut être payé depuis elle.", "Your node has put the latest state on the chain. This panel shows the closing until your share is back in your wallet.": "Votre nœud a mis le dernier état sur la chaîne. Ce panneau suit la fermeture jusqu'à ce que votre part soit revenue dans votre portefeuille.", "The peer has the closing to sign. The closing transaction then waits for a block, and this panel follows it until the funds are back.": "L'autre portefeuille doit signer la fermeture. La transaction attend ensuite un bloc, et ce panneau la suit jusqu'au retour des fonds.", "The people close to you find you by typing one of these names.": "Vos proches vous trouvent en tapant l'un de ces noms.", "Choose your name: it is what the people close to you will type to find you. It is yours for life.": "Choisissez votre nom : c'est lui que vos proches taperont pour vous trouver. Il est à vous pour toujours.", "This computer's clock seems late": "L'horloge de cet ordinateur semble en retard", "Several peers sent blocks dated in this computer's future, and they were refused. A clock running late cuts the wallet off from the network. Set this computer to the right time (automatic time), then restart the wallet.": "Plusieurs ordinateurs du réseau ont envoyé des blocs datés dans le futur de cet ordinateur, et ils ont été refusés. Une horloge en retard coupe le portefeuille du réseau. Mettez cet ordinateur à l'heure (heure automatique), puis relancez le portefeuille.", "Type the code from your sheet.": "Tapez le code de votre feuille.", "Not checked": "Non vérifié", "Coins gathered": "Pièces regroupées", "Back to you, in one coin": "Vous revient, en une seule pièce", "Gather them": "Les regrouper", "When the other side reconnects, or when its holder closes it, the channel closes with its latest balances, and your share comes back to your balance by itself. Leave this wallet open until then.": "Quand l'autre côté se reconnecte, ou quand son détenteur le ferme, le canal se ferme avec ses derniers soldes, et votre part revient d'elle-même dans votre solde. Laissez ce portefeuille ouvert jusque-là.", "The other side seems to run an older copy of this channel": "L'autre côté semble utiliser une copie plus ancienne de ce canal", "older copy": "copie plus ancienne", "The other side is not reachable right now": "L'autre côté n'est pas joignable pour l'instant", "Its wallet must be open and connected: a computer asleep or closed drops the connection. Your funds stay in the channel, safe; you pay as soon as it is back.": "Son portefeuille doit être ouvert et connecté : un ordinateur en veille ou fermé coupe la connexion. Vos fonds restent dans le canal, en sécurité ; vous payez dès qu'il revient.", "Connect again": "Se reconnecter", "The other side is not reachable right now: its wallet must be open and connected. Nothing was sent; pay again once it is back.": "L'autre côté n'est pas joignable pour l'instant : son portefeuille doit être ouvert et connecté. Rien n'est parti ; payez de nouveau dès qu'il revient.", "Coins are being added to this channel: payments and closes resume once the addition is buried in the chain, a few blocks.": "Des Q21 sont en cours d'ajout dans ce canal : les paiements et la fermeture reprennent dès que l'ajout est enfoui dans la chaîne, quelques blocs.", "The other side's wallet cannot take an addition yet: it needs version 0.5.5 or later.": "Le portefeuille de l'autre côté ne peut pas encore recevoir d'ajout : il lui faut la version 0.5.5 ou plus récente.", "The other side made a payment at the same moment, which went first. Nothing was added: add again.": "L'autre côté a payé au même moment, et son paiement est passé d'abord. Rien n'a été ajouté : recommencez l'ajout.", "A payment is still settling in this channel. Try again in a few seconds.": "Un paiement est encore en cours dans ce canal. Réessayez dans quelques secondes.", "adding Q21": "ajout de Q21 en cours", "Your last addition crossed a payment from the other side and was not made. You can add again.": "Votre dernier ajout a croisé un paiement de l'autre côté et n'a pas été fait. Vous pouvez recommencer.", "Add Q21": "Ajouter des Q21", "Adding Q21 to the channel": "Ajout de Q21 dans le canal", "The other side is adding Q21 to the channel": "L'autre côté ajoute des Q21 dans le canal", "Waiting for the other side to sign it.": "En attente de la signature de l'autre côté.", "Signed by both sides. Waiting for a block to include it.": "Signé des deux côtés. En attente d'un bloc qui l'inclue.", "Payments in this channel pause until it is buried in the chain, then resume by themselves. Nothing to do.": "Les paiements de ce canal sont en pause jusqu'à ce qu'il soit enfoui dans la chaîne, puis reprennent d'eux-mêmes. Rien à faire.", "you added to the channel": "vous avez ajouté au canal", "the other side added to the channel": "l'autre côté a ajouté au canal", "Add Q21 to this channel": "Ajouter des Q21 dans ce canal", "Amount to add (Q21)": "Montant à ajouter (Q21)", "It comes from your available balance. Once the addition is buried in the chain, a few blocks, you can send that much more in this channel; payments pause until then.": "Il est pris sur votre solde disponible. Une fois l'ajout enfoui dans la chaîne, quelques blocs, vous pouvez envoyer d'autant plus dans ce canal ; d'ici là, les paiements sont en pause.", "Addition not prepared": "Ajout non préparé", "This copy of the wallet is older than the channel: nothing can be added from it.": "Cette copie du portefeuille est plus ancienne que le canal : rien ne peut y être ajouté depuis elle.", "Coins are being added to this channel already. Wait until the addition is buried.": "Des Q21 sont déjà en cours d'ajout dans ce canal. Attendez que l'ajout soit enfoui.", "Your available balance is too low for this amount and the fee.": "Votre solde disponible est trop bas pour ce montant et les frais.", "Confirm the addition": "Confirmer l'ajout", "An addition goes through the chain": "Un ajout passe par la chaîne", "Its coins leave your available balance now. Payments in this channel pause until it is buried in the chain, a few blocks; the channel stays the same, with the same person.": "Ses Q21 quittent votre solde disponible dès maintenant. Les paiements de ce canal sont en pause jusqu'à ce qu'il soit enfoui dans la chaîne, quelques blocs ; le canal reste le même, avec la même personne.", "Amount added": "Montant ajouté", "Fee, on the chain": "Frais, sur la chaîne", "In the channel afterwards": "Dans le canal ensuite", "You can send afterwards": "Vous pourrez envoyer ensuite", "Add now": "Ajouter maintenant", "Adding…": "Ajout…", "✓ Addition under way": "✓ Ajout en cours", "Both sides signed it; it now waits for the chain. This panel follows it until payments resume.": "Les deux côtés l'ont signé ; il attend maintenant la chaîne. Ce panneau le suit jusqu'à la reprise des paiements.", "✓ Addition sent": "✓ Ajout envoyé", "The other side has not signed it yet: it completes on its own when it does.": "L'autre côté ne l'a pas encore signé : il se termine tout seul quand il le fera.", "Nothing added": "Rien n'a été ajouté", "Kept to close it alone, comes back to you": "Gardé pour pouvoir fermer seul, il vous revient", "You can send in it": "Vous pourrez y envoyer", "The side that opened the channel keeps a tiny amount in it to be able to close it alone: send a little less.": "Le côté qui a ouvert le canal y garde une toute petite somme pour pouvoir le fermer seul : envoyez un peu moins.", "Number of tries your computer made to find a block": "Nombre d'essais faits par votre ordinateur pour trouver un bloc", "Last block": "Dernier bloc", "Mining memory": "Mémoire du minage", "Memory that mining uses; it grows a little about every 2 months": "Mémoire que le minage utilise\u00a0; elle augmente un peu tous les 2 mois environ", "Catching up with the network": "Rattrapage du réseau en cours", "just now": "à l'instant", "since launch": "depuis le lancement", "Tor is off": "Tor est éteint", "Other computers on the network see your internet address. Turn Tor on to stay anonymous.": "Les autres ordinateurs du réseau voient votre adresse internet. Allumez Tor pour rester anonyme.", "You are anonymous with Tor": "Vous êtes anonyme grâce à Tor", "Your connection goes through Tor: no one can see your internet address or know where you are.": "Votre connexion passe par Tor\u00a0: personne ne peut voir votre adresse internet ni savoir où vous êtes.", "Tor is already included in the wallet: nothing to install, it starts by itself.": "Tor est déjà inclus dans le portefeuille\u00a0: rien à installer, il démarre tout seul.", "On this computer, the wallet uses the Tor already installed: the Tor service, or Tor Browser left open.": "Sur cet ordinateur, le portefeuille utilise le Tor déjà installé\u00a0: le service Tor, ou Tor Browser laissé ouvert.", "The change applies the next time the wallet starts.": "Le changement s'applique au prochain lancement.", "You use the network": "Vous utilisez le réseau", "Your wallet connects to others to work. That is all it needs.": "Votre portefeuille se connecte aux autres pour fonctionner. C'est suffisant pour tout faire.", "A node is a computer that welcomes the others. The more there are, the stronger and more independent Q21 is.": "Un nœud, c'est un ordinateur qui accueille les autres. Plus il y en a, plus Q21 est solide et indépendant.", "Your internet address will be visible: turn Tor on just above to hide it.": "Votre adresse internet sera visible\u00a0: allumez Tor juste au-dessus pour la cacher.", "With Tor, no one knows where you are. The change applies the next time the wallet starts.": "Avec Tor, personne ne sait où vous êtes. Le changement s'applique au prochain lancement.", "You are a hidden node": "Vous êtes un nœud caché", "You are a node": "Vous êtes un nœud", "Others can also connect to you: you make the network stronger while staying anonymous. Thank you!": "Les autres peuvent aussi se connecter à vous\u00a0: vous renforcez le réseau tout en restant anonyme. Merci\u00a0!", "Others can also connect to you: you make the network stronger. Thank you!": "Les autres peuvent aussi se connecter à vous\u00a0: vous renforcez le réseau. Merci\u00a0!", "Become a node": "Devenir un nœud", "Stop being a node": "Ne plus être un nœud", "Your wallet will be a node the next time it starts.": "Votre portefeuille sera un nœud au prochain lancement.", "Your wallet will stop being a node the next time it starts.": "Votre portefeuille ne sera plus un nœud au prochain lancement.", "Your blocks leave from your internet address. Turn Tor on to mine discreetly.": "Vos blocs partent de votre adresse internet. Allumez Tor pour miner en toute discrétion.", "Connected to 1 node through Tor": "Connecté à 1 nœud via Tor", "With this code, you get your whole wallet back — addresses and funds — on any computer: Windows, Mac, Linux or Raspberry Pi. Just choose “I already have a backup code”.": "Avec ce code, vous retrouvez tout votre portefeuille, adresses et fonds, sur n'importe quel ordinateur\u00a0: Windows, Mac, Linux ou Raspberry Pi. Choisissez simplement «\u00a0I already have a backup code\u00a0» (J'ai déjà un code de sauvegarde).", "If a private channel was open, your share comes back to your balance when the other person closes it. They close at the state they choose: a restored wallet can no longer contest an older one.": "Si un canal privé était ouvert, votre part revient dans votre solde quand l'autre personne le ferme. Elle le ferme sur l'état de son choix\u00a0: un portefeuille restauré ne peut plus en contester un plus ancien.", "Never take a photo of this code and never save it online: anyone who reads it can take your funds. Do not confuse it with your": "Ne prenez jamais ce code en photo et ne l'enregistrez pas en ligne\u00a0: quiconque le lit peut prendre vos fonds. Ne le confondez pas avec votre", ", which only protects the wallet on this computer.": ", qui protège seulement le portefeuille sur cet ordinateur.", "Test my backup code": "Tester mon code de sauvegarde", "The code stays on your computer and is never saved.": "Le code reste sur votre ordinateur et n'est jamais enregistré.", "Code from your sheet": "Code de votre feuille", "Test my code": "Tester mon code", "✓ Your sheet is good!": "✓ Votre feuille est bonne\u00a0!", "It gets this wallet back. Keep it somewhere safe, away from the computer.": "Elle permet de retrouver ce portefeuille. Rangez-la en lieu sûr, loin de l'ordinateur.", "Why Q21 resists quantum computers": "Pourquoi Q21 résiste aux ordinateurs quantiques", "Give this address to the person who wants to send you Q21. It is a bit like your bank details.": "Donnez cette adresse à la personne qui veut vous envoyer des Q21. C'est un peu votre RIB.", "The one above. Your older addresses stay valid forever: nothing gets lost.": "Celle du dessus. Vos anciennes adresses restent valables pour toujours\u00a0: rien ne se perd.", "Tip: create a new address for each person. It is free, and no one can link your payments together.": "Astuce\u00a0: créez une nouvelle adresse pour chaque personne. C'est gratuit, et personne ne peut relier vos paiements entre eux.", "All your addresses come from your backup code: it is enough to get them all back. Your balance is their total. Mining creates one per block found: they are tidied away below.": "Toutes vos adresses viennent de votre code de sauvegarde\u00a0: il suffit à les retrouver toutes. Votre solde, c'est leur total. Le minage en crée une par bloc trouvé\u00a0: elles sont rangées plus bas.", "Search your addresses": "Rechercher une de vos adresses", "A typo? The wallet spots it and blocks the payment.": "Une faute de frappe\u00a0? Le portefeuille la repère et bloque l'envoi.", "Up to 8 digits after the decimal point.": "Jusqu'à 8 chiffres après la virgule.", "Pay several people in one payment, and pay the fee only once.": "Payez plusieurs personnes en un seul envoi, et ne payez les frais qu'une fois.", "Network fee (Q21)": "Frais du réseau (Q21)", "Calculated automatically. You can change it.": "Calculés automatiquement. Vous pouvez les modifier.", "Fee setting (advanced)": "Réglage des frais (avancé)", "Leave 2. If the payment is refused for “fee too low”, put 3 or 4, then Recalculate the fee.": "Laissez 2. Si l'envoi est refusé pour «\u00a0frais trop bas\u00a0», mettez 3 ou 4, puis Recalculer les frais.", "Recalculate the fee": "Recalculer les frais", "Read the address carefully: no one will be able to undo a mistake.": "Relisez bien l'adresse\u00a0: personne ne pourra annuler une erreur.", "✓ Payment sent!": "✓ Paiement envoyé\u00a0!", "It will be confirmed in about 2 minutes, at the next block. You will see it in Activity.": "Il sera confirmé dans 2 minutes environ, au prochain bloc. Vous allez le voir dans Activité.", "The fee had to rise slightly: what would come back to you as change is too small to keep. Raise the fee to the amount shown, or change the amount slightly.": "Les frais doivent augmenter un peu\u00a0: la monnaie qui vous reviendrait est trop petite pour être gardée. Montez les frais au montant indiqué, ou changez légèrement le montant.", "This address belongs to another network: nothing can be sent to it from here.": "Cette adresse appartient à un autre réseau\u00a0: rien ne peut lui être envoyé d'ici.", "Invalid address: a character is probably mistyped.": "Adresse invalide\u00a0: un caractère est sans doute mal recopié.", "Your balance is too low for this amount and the fee.": "Solde insuffisant pour ce montant et les frais.", "A previous payment is not confirmed yet. Wait for the next block (about 2 minutes), then try again.": "Un envoi précédent n'est pas encore confirmé. Attendez le prochain bloc (2 minutes environ), puis réessayez.", "This amount needs too many small coins at once. Gather your small coins with the button below, then send again.": "Ce montant demande trop de petites pièces à la fois. Rassemblez vos petites pièces avec le bouton ci-dessous, puis renvoyez.", "The minimum amount is 0.0001 Q21.": "Le montant minimum est de 0,0001 Q21.", "The fee is too low. In “Fee setting (advanced)”, put 3 or 4, then Recalculate the fee.": "Les frais sont trop bas. Dans «\u00a0Réglage des frais (avancé)\u00a0», mettez 3 ou 4, puis Recalculer les frais.", "No one receives it, not even a miner: it leaves the supply for good. The name is then yours for life, tied to this wallet's backup code. No one can take it from you, nor register a name that looks like it.": "Personne ne le reçoit, pas même un mineur\u00a0: il quitte la masse monétaire pour toujours. Le nom est alors à vous à vie, lié au code de sauvegarde de ce portefeuille. Personne ne peut vous le prendre, ni enregistrer un nom qui lui ressemble.", "This wallet has no identity yet: it needs a backup code and the post-quantum signer.": "Ce portefeuille n'a pas encore d'identité\u00a0: il lui faut un code de sauvegarde et le signataire post-quantique.", "3 to 30 characters: lowercase letters, digits and hyphens. This name is yours forever, tied to your backup code. 3 names at most.": "3 à 30 caractères\u00a0: lettres minuscules, chiffres et tirets. Ce nom est à vous pour toujours, lié à votre code de sauvegarde. 3 noms maximum.", "My verified contacts": "Mes contacts vérifiés", "A wallet connected right now": "Un portefeuille connecté en ce moment", "This amount is set aside for this channel. You pay this person with it, and what remains comes back to your balance when the channel closes.": "Ce montant est réservé à ce canal. Vous payez cette personne avec, et ce qui reste revient dans votre solde à la fermeture.", "Nothing proves who is behind it. Check together first with the words read aloud.": "Rien ne prouve qui est derrière. Vérifiez d'abord ensemble avec les mots lus à voix haute.", "I know who it is": "Je sais qui c'est", "“Arriving” is a payment you received: it becomes final in about a second.": "«\u00a0En cours d'arrivée\u00a0»\u00a0: un paiement reçu, définitif en une seconde environ.", "You set an amount aside for one person. Then you pay each other instantly and almost for free. When it closes, each one gets their share back.": "Vous mettez une somme de côté pour une personne. Ensuite, vous vous payez l'un l'autre instantanément et presque gratuitement. À la fermeture, chacun récupère sa part.", "Amount too high: send at most what “You can send” shows.": "Montant trop élevé\u00a0: envoyez au maximum ce qui est indiqué dans «\u00a0Vous pouvez envoyer\u00a0».", "Only recent movements are shown. Older ones are not lost: they are in your balance.": "Seuls les mouvements récents sont affichés. Les plus anciens ne sont pas perdus\u00a0: ils sont bien dans votre solde.", "Confirmations: the number of blocks added since the payment. From 1, it is confirmed.": "Confirmations\u00a0: nombre de blocs ajoutés depuis votre paiement. Dès 1, il est validé.", "My contacts": "Mes contacts", "Choose a contact and the address fills in by itself.": "Choisissez un contact\u00a0: l'adresse se remplit toute seule.", "Choose a contact…": "Choisir un contact…", "Save the addresses you send to under a name: Mum, Dad, an exchange… Each address is checked before it is saved.": "Enregistrez les adresses auxquelles vous envoyez sous un nom\u00a0: Maman, Papa, une plateforme d'échange… Chaque adresse est vérifiée avant d'être enregistrée.", "Add a contact": "Ajouter un contact", "Contact name": "Nom du contact", "Address": "Adresse", "What is it for? (optional)": "À quoi correspond-elle\u00a0? (facultatif)", "What is it for?": "À quoi correspond-elle\u00a0?", "No contact yet. Add the addresses you send to, to find them again in one click.": "Aucun contact pour l'instant. Ajoutez les adresses auxquelles vous envoyez, pour les retrouver en un clic.", "Give this contact a name.": "Donnez un nom à ce contact.", "Paste the address of this contact.": "Collez l'adresse de ce contact.", "Save this contact?": "Enregistrer ce contact\u00a0?", "Check the address character by character: a payment to a wrong address cannot be undone.": "Vérifiez l'adresse caractère par caractère\u00a0: un paiement vers une mauvaise adresse ne peut pas être annulé.", "Save this contact": "Enregistrer ce contact", "✓ Contact saved": "✓ Contact enregistré", "Contact not saved": "Contact non enregistré", "Remove this contact? The address itself is not affected.": "Retirer ce contact\u00a0? L'adresse elle-même n'est pas touchée.", "Yes, remove": "Oui, retirer", "✓ Contact removed": "✓ Contact retiré", "Save this address in My contacts": "Enregistrer cette adresse dans Mes contacts", "This address belongs to another network.": "Cette adresse appartient à un autre réseau.", "Your contacts are full: remove one first.": "Vos contacts sont pleins\u00a0: retirez-en un d'abord.", "This contact no longer exists.": "Ce contact n'existe plus.", "Each amount must be at least 0.0001 Q21.": "Chaque montant doit être d'au moins 0,0001 Q21.", "Another contact already has this name, or one that looks just like it.": "Un autre contact porte déjà ce nom, ou un nom qui lui ressemble à s'y méprendre.", "Another contact already has this name.": "Un autre contact porte déjà ce nom.", "The other side says this copy is old": "L'autre côté dit que cette copie est ancienne", "It never proved it. If you restored this wallet from a backup, do not close alone: an old copy closed alone can lose the whole channel. If you did not, you can go on.": "Il ne l'a jamais prouvé. Si vous avez restauré ce portefeuille depuis une sauvegarde, ne fermez pas seul\u00a0: une ancienne copie fermée seule peut perdre tout le canal. Sinon, vous pouvez continuer.", "I did not restore this wallet from a backup": "Je n'ai pas restauré ce portefeuille depuis une sauvegarde", "Tick the box first, only if this wallet was not restored from a backup.": "Cochez d'abord la case, seulement si ce portefeuille n'a pas été restauré depuis une sauvegarde.", "The other side said this copy is older, without proving it. Close alone only if this wallet was not restored from a backup.": "L'autre côté a dit que cette copie est plus ancienne, sans le prouver. Fermez seul uniquement si ce portefeuille n'a pas été restauré depuis une sauvegarde.", "This name cannot be used: it looks like another contact's, or imitates letters. Choose another.": "Ce nom ne peut pas être utilisé\u00a0: il ressemble à celui d'un autre contact, ou imite des lettres. Choisissez-en un autre.", "This name is written with characters that imitate letters: write it with ordinary letters.": "Ce nom est écrit avec des caractères qui imitent des lettres\u00a0: écrivez-le avec des lettres ordinaires.", "⚠ Looks like another contact:": "⚠ Ressemble à un autre contact\u00a0:", ". Check the address before paying.": ". Vérifiez l'adresse avant de payer.", "This name looks like another contact's. Check the address character by character.": "Ce nom ressemble à celui d'un autre contact. Vérifiez l'adresse caractère par caractère.", "This wallet signs with a different signature than the default one, and payment channels need the default one. To open channels, create a new wallet with the default signature.": "Ce portefeuille signe avec une autre signature que celle par défaut, et les canaux de paiement ont besoin de celle par défaut. Pour ouvrir des canaux, crée un nouveau portefeuille avec la signature par défaut.", "This wallet signs with a different signature than the default one: a closing agreed with the other side would pay it an address it cannot spend. Close the channel alone: your share comes back to your identity address, where a button brings it back to your balance.": "Ce portefeuille signe avec une autre signature que celle par défaut\u00a0: une fermeture d'un commun accord lui paierait une adresse qu'il ne peut pas dépenser. Fermez le canal seul\u00a0: votre part revient sur votre adresse d'identité, où un bouton la ramène dans votre solde.", "Close this channel alone": "Fermer ce canal seul", "The channel closes from this wallet, without the other side. Your share comes back after the delay agreed at the opening.": "Le canal se ferme depuis ce portefeuille, sans l'autre côté. Votre part revient après le délai convenu à l'ouverture.", "You can now open a channel with this contact, or verify it.": "Vous pouvez maintenant ouvrir un canal avec ce contact, ou le vérifier.", "Through Tor, this takes up to a minute.": "Par Tor, cela prend jusqu'à une minute.", "The computers you are connected to are asked where it is.": "On demande aux ordinateurs connectés où il se trouve.", "Opening in progress": "Ouverture en cours", "Waiting for a block to include the funding.": "En attente d'un bloc qui inclut le financement.", "The channel opens once the last block is in: payments can start then.": "Le canal s'ouvre dès que le dernier bloc est arrivé\u00a0: les paiements peuvent alors commencer.", "Trying to reach this contact…": "On essaie de joindre ce contact…", "Their computer may have just woken up or been updated: this can take a few minutes. The wallet tries again by itself.": "Son ordinateur vient peut-être de se réveiller ou d'être mis à jour\u00a0: cela peut prendre quelques minutes. Le portefeuille réessaie tout seul.", "This contact cannot receive calls yet": "Ce contact ne peut pas encore recevoir d'appel", "But they can call you: ask them to press Connect on their side. Meanwhile, the wallet keeps looking for them.": "Mais il peut vous appeler\u00a0: demandez-lui d'appuyer sur Connecter de son côté. En attendant, le portefeuille continue de le chercher.", "This contact cannot be reached for now": "Ce contact n'est pas joignable pour l'instant", "Their wallet is probably closed, or their computer asleep. Nothing is lost: press Connect again later, or ask them to call you.": "Son portefeuille est sans doute fermé, ou son ordinateur en veille. Rien n'est perdu\u00a0: appuyez de nouveau sur Connecter plus tard, ou demandez-lui de vous appeler.", "But they can call you: ask them to press Connect on their side.": "Mais il peut vous appeler\u00a0: demandez-lui d'appuyer sur Connecter de son côté.", "Tor is preparing your address: your contacts can call you in a few minutes.": "Tor prépare votre adresse\u00a0: vos contacts pourront vous appeler dans quelques minutes.", "Your contacts can call you: your address answers.": "Vos contacts peuvent vous appeler\u00a0: votre adresse répond.", "Your address does not answer right now. The wallet starts Tor again by itself: nothing to do for now.": "Votre adresse ne répond pas pour le moment. Le portefeuille relance Tor tout seul\u00a0: rien à faire pour l'instant.", "Your address is being set up on the network, a few minutes after the wallet opens or the computer wakes: your contacts can call you in a moment.": "Votre adresse se met en place sur le réseau, quelques minutes après l'ouverture du portefeuille ou le réveil de l'ordinateur\u00a0: vos contacts pourront vous appeler dans un instant.", "Your contacts cannot call this wallet for now: on the Network page, turn on “Become a node” (with Tor, your address stays hidden). You can still call them.": "Vos contacts ne peuvent pas appeler ce portefeuille pour l'instant\u00a0: sur la page Réseau, activez «\u00a0Devenir un nœud\u00a0» (avec Tor, votre adresse reste cachée). Vous pouvez toujours les appeler, vous.", "It was probably restored from a backup, and can no longer pay or close safely. If you did not restore this wallet from a backup either, close the channel now: the other side gets its share back, and yours comes back after the delay.": "Elle a sans doute été restaurée depuis une sauvegarde, et ne peut plus payer ni fermer sans risque. Si vous n'avez pas non plus restauré ce portefeuille depuis une sauvegarde, fermez le canal maintenant\u00a0: l'autre côté récupère sa part, et la vôtre revient après le délai.", "The other side seems to run an older copy": "L'autre côté semble utiliser une copie plus ancienne", "Close alone only if this wallet was not restored from a backup: if it was, its latest state is an old one, and closing alone could lose the whole channel.": "Ne fermez seul que si ce portefeuille n'a pas été restauré depuis une sauvegarde\u00a0: s'il l'a été, son dernier état est ancien, et fermer seul pourrait faire perdre tout le canal.", "The other side seems to run an older copy of the channel. Close alone only if this wallet was not restored from a backup.": "L'autre côté semble utiliser une copie plus ancienne du canal. Ne fermez seul que si ce portefeuille n'a pas été restauré depuis une sauvegarde.", "The words changed on the screen: read the new words aloud together, then answer again.": "Les mots ont changé à l'écran\u00a0: lisez ensemble les nouveaux mots à voix haute, puis répondez de nouveau.", "The wallet has stopped": "Le portefeuille est arrêté", "This page no longer shows anything. Start Q21 Wallet again: it opens a new page. You can close this one.": "Cette page n'affiche plus rien. Relancez Q21 Wallet\u00a0: il ouvre une nouvelle page. Vous pouvez fermer celle-ci.", "The chain was reorganized and this channel's funding must confirm again. Nothing is lost: payments resume by themselves once it does, usually within a few blocks.": "La chaîne s'est réorganisée et le financement de ce canal doit être confirmé à nouveau. Rien n'est perdu\u00a0: les paiements reprennent tout seuls dès qu'il l'est, en général en quelques blocs.", "You already have many recent channels with this contact. Closed channels stay watched for about a day for your safety; you can open a new one tomorrow.": "Vous avez déjà beaucoup de canaux récents avec ce contact. Les canaux fermés restent surveillés environ un jour pour votre sécurité\u00a0; vous pourrez en ouvrir un nouveau demain.", "the wallet has stopped": "le portefeuille s'est arrêté", "the wallet does not answer": "le portefeuille ne répond pas", "The last addition to this channel is still being secured: you can add again in about a day. Payments go on meanwhile.": "Le dernier ajout à ce canal est encore en cours de sécurisation\u00a0: vous pourrez en faire un autre dans environ un jour. Les paiements continuent pendant ce temps.", "The last 10 blocks came about every minute": "Les 10 derniers blocs sont arrivés environ toutes les minutes", "The last 10 blocks came about every 2 minutes": "Les 10 derniers blocs sont arrivés environ toutes les 2 minutes", "This addition can no longer happen: a coin it was to add was spent elsewhere. Close the channel without the other side: your share comes back after the channel's delay.": "Cet ajout ne peut plus se faire\u00a0: une pièce qu'il devait ajouter a été dépensée ailleurs. Fermez le canal sans l'autre côté\u00a0: votre part vous revient après le délai du canal.", "This addition can no longer happen": "Cet ajout ne peut plus se faire", "A coin it was to add has been spent elsewhere, so it will never be in a block. Payments in this channel cannot resume: close it without the other side, below. Your share comes back to your balance after the channel's delay.": "Une pièce qu'il devait ajouter a été dépensée ailleurs\u00a0: il n'entrera jamais dans un bloc. Les paiements de ce canal ne peuvent pas reprendre\u00a0: fermez-le sans l'autre côté, ci-dessous. Votre part revient dans votre solde après le délai du canal.", "given up": "abandonné", "nothing": "rien", "its name now belongs to someone else": "son nom appartient désormais à quelqu'un d'autre", "Once the closing fee is paid, your share of this channel would be too small for the chain to keep, and would be lost. Let the other side close it.": "Une fois les frais de fermeture payés, votre part de ce canal serait trop petite pour que la chaîne la garde, et serait perdue. Laissez l'autre côté le fermer.", "Fee to bring your share to your wallet": "Frais pour ramener votre part dans votre portefeuille", "Most it could be, if a tiny leftover can't be returned": "Au plus, si une petite monnaie ne peut pas être rendue", "Check that the code written on your sheet is right, without changing anything in your wallet.": "Vérifiez que le code noté sur votre feuille est juste, sans rien changer à votre portefeuille.", "Type it from your sheet: pasting is not accepted here. Only its beginning and its last four characters stay visible.": "Tapez-le depuis votre feuille\u00a0: le coller n'est pas accepté ici. Seuls son début et ses quatre derniers caractères restent visibles.", "This code is not right.": "Ce code n'est pas bon.", "Type the code from your sheet: pasting is not accepted here.": "Tapez le code depuis votre feuille\u00a0: le coller n'est pas accepté ici.", "Erased after two minutes without typing.": "Effacé après deux minutes sans saisie.", "Too many attempts. Wait a minute.": "Trop d'essais. Attendez une minute.", "No peer connected: an entry point refused this connection because too many nodes from your network are already connected to it (at most 4 per home connection).": "Aucun ordinateur du réseau connecté\u00a0: un point d'entrée a refusé cette connexion, car trop de nœuds de votre réseau y sont déjà reliés (4 au plus par connexion internet).", "Starting…": "Démarrage…", "Speed": "Vitesse", "Economy: may wait several blocks": "Économique\u00a0: peut attendre plusieurs blocs", "Normal": "Normale", "Fast: next block, pays more": "Rapide\u00a0: bloc suivant, coûte plus", "The fee follows the speed. When the network is busy, Fast pays more to go first.": "Les frais suivent la vitesse. Quand le réseau est chargé, Rapide paie plus pour passer en premier.", "Accelerate": "Accélérer", "Accelerate this payment": "Accélérer ce paiement", "A new transaction from your wallet to itself spends the change of this payment and pays for both: miners take them together, in one of the next blocks.": "Une nouvelle transaction de votre portefeuille vers lui-même dépense la monnaie de ce paiement et paie pour les deux\u00a0: les mineurs les prennent ensemble, dans un des prochains blocs.", "Extra fee": "Frais en plus", "Accelerating…": "Accélération…", "✓ Payment accelerated": "✓ Paiement accéléré", "Both should be confirmed in one of the next blocks.": "Les deux devraient être confirmés dans un des prochains blocs.", "This payment could not be accelerated": "Ce paiement n'a pas pu être accéléré", "The network is full: getting in now costs more than the wallet pays on its own. Wait a few blocks, or type a fee yourself.": "Le réseau est plein\u00a0: y entrer maintenant coûte plus que ce que le portefeuille paie de lui-même. Attendez quelques blocs, ou tapez vous-même des frais.", "Your share of this channel is too small to pay the closing fee. Let the other side close it, or close it without the other side.": "Votre part de ce canal est trop petite pour payer les frais de fermeture. Laissez l'autre côté le fermer, ou fermez-le sans l'autre côté.", "The network is full": "Le réseau est plein", "Yes, I accept": "Oui, j'accepte", "No, I cancel": "Non, j'annule", "Your payment is kept waiting; it will leave as soon as possible. Leave the wallet open.": "Votre paiement est gardé en attente, il partira dès que possible. Laissez le portefeuille ouvert.", "Cancel this payment": "Annuler ce paiement", "Payment canceled. Nothing was sent or debited.": "Paiement annulé. Rien n'a été envoyé ni débité.", "Your payment could not leave in 24 hours. Nothing was sent or debited.": "Votre paiement n'a pas pu partir en 24 heures. Rien n'a été envoyé ni débité.", "Waiting to leave": "En attente d'envoi", "Maximum fee (Q21)": "Frais maximum (Q21)", "Maximum fee": "Frais maximum", "including": "dont", "Q21 waiting to leave": "Q21 en attente d'envoi", "Leaving now": "Départ en cours", "It is leaving right now and can no longer be canceled.": "Il part en ce moment et ne peut plus être annulé.", "Your payment has left.": "Votre paiement est parti.", "The maximum fee cannot be lower than the one proposed.": "Les frais maximum ne peuvent pas être inférieurs à ceux proposés.", "The wallet did not answer. You can press “Yes, I accept” again: the payment is never kept twice.": "Le portefeuille n'a pas répondu. Vous pouvez appuyer de nouveau sur «\u00a0Oui, j'accepte\u00a0»\u00a0: le paiement n'est jamais gardé deux fois.", "Look at “Waiting to leave”: if the payment is there, you can cancel it.": "Regardez «\u00a0En attente d'envoi\u00a0»\u00a0: si le paiement y figure, vous pouvez l'annuler.", "The list of payments kept waiting could not be read: none of them will leave. Look at your history before sending again.": "La liste des paiements gardés en attente n'a pas pu être lue\u00a0: aucun d'eux ne partira. Regardez votre historique avant de renvoyer un paiement."}, "ja": {"Result unknown": "結果不明", "The wallet did not answer: the payment may have left. Look at History before sending again.": "ウォレットが応答しませんでした。送金はすでに出ている可能性があります。もう一度送る前に「履歴」を確認してください。", "It may wait a few blocks before it is confirmed. You will see it in History.": "確定まで数ブロック待つことがあります。「履歴」に表示されます。", "Home": "ホーム", "History": "履歴", "Receive Q21": "Q21 を受け取る", "Economy": "エコノミー", "Fast": "高速", "Share": "共有", "QR code of your address": "あなたのアドレスのQRコード", "Full mode: several recipients, fee by hand": "詳細モード：複数の宛先、手数料の手動指定", "Full mode: all your addresses": "詳細モード：すべてのアドレス", "Full mode: every detail": "詳細モード：すべての詳細", "It will be confirmed in about 2 minutes, at the next block. You will see it in History.": "約 2 分後、次のブロックで確定します。「履歴」に表示されます。", "The network is busy right now: the wallet does not pay more on its own. Wait a few blocks, then try again.": "現在ネットワークが混雑しています。ウォレットが自動で手数料を上げることはありません。数ブロック待ってから、もう一度お試しください。", "The fee changed after your review: nothing was sent. Check the new figures.": "確認のあとで手数料が変わりました。何も送られていません。新しい金額を確認してください。", "The fee is too low for the network right now. Try again with the speed Fast.": "現在のネットワークには手数料が低すぎます。速度「高速」でもう一度お試しください。", "Name registration": "名前の登録", "Nothing of this kind yet.": "この種類の履歴はまだありません。", "Some blocks could not be read: the full mode says what to do.": "一部のブロックを読めませんでした。対処法は詳細モードにあります。", "Simple": "シンプル", "Full": "詳細", "Display": "表示", "Simple mode": "シンプル表示", "Your backup code is your wallet. Check it once, on paper.": "バックアップコードがあなたのウォレットです。一度、紙で確認してください。", "Check my code": "コードを確認", "Start or stop mining": "マイニングを開始または停止", "Press to mine": "押してマイニング", "On · press to stop": "稼働中 · 押すと停止", "One click to mine with your computer": "ワンクリックで、このコンピューターでマイニング", "Your computer is mining Q21": "このコンピューターがQ21をマイニング中", "Q21 earned since launch": "起動以来に得たQ21", "blocks found": "発見ブロック", "It is a lottery: nothing is promised. Each reward becomes spendable after a waiting period.": "これは抽選です。何も約束されません。報酬は待機期間のあとに使えるようになります。", "Your balance": "残高", "Q21 on the way from mining": "Q21 がマイニングから確定待ち", "Latest activity": "最近の履歴", "See all": "すべて表示", "Mining reward": "マイニング報酬", "Payment sent": "送金", "Payment received": "受け取り", "Nothing yet. Press the button to mine, or receive Q21.": "まだ何もありません。ボタンを押してマイニングするか、Q21を受け取ってください。", "The other wallet asked for it. Go on only if you know this person and are talking with them now, face to face or on a call to or from a number you already had. The words prove the wallet belongs to the voice you hear; they cannot prove whose voice it is: a voice can be imitated. Q21 has no support desk, and nobody from the project verifies wallets.": "相手のウォレットが求めてきた確認です。この人を知っていて、いま対面で、または以前から知っている番号との通話で話している場合にだけ続けてください。単語が証明するのは、聞こえている声の主のウォレットであることだけで、その声が誰のものかは証明できません。声はまねできます。Q21にはサポート窓口がなく、プロジェクトの誰もウォレットを確認しません。", "I know this person, and we are face to face or on a call to or from a number I already had": "この人を知っていて、対面しているか、以前から知っている番号で通話している", "Nobody needs this code but you: not someone helping you, not the project, not a website, not a program that talks with you. Anyone who asks for it wants your funds. It is only ever typed on this computer: on the first screen of a new wallet, to restore it, and in the test below.": "このコードが必要なのはあなただけです。手伝ってくれる人も、プロジェクトも、ウェブサイトも、会話するプログラムも必要としません。これを求める人はあなたの資金を狙っています。入力するのはこのコンピューター上だけです。新しいウォレットの最初の画面（復元のため）と、下のテストです。", "No website can do this test. If any other page asks for your code, close it.": "このテストができるウェブサイトはありません。ほかのページがコードを求めてきたら、閉じてください。", "If this wallet's folder has ever been replaced by a copy since the channel opened, do not close alone: an old copy closed alone can lose the whole channel. If someone told you to close alone or to put back a copy, wait: nobody helping you needs either, and waiting is the safe choice.": "チャネルを開いてから、このウォレットのフォルダーを一度でもコピーで置き換えたことがあるなら、単独で閉じないでください。古いコピーを単独で閉じると、チャネル全体を失うことがあります。誰かに単独で閉じるよう、またはコピーを戻すよう言われたなら、待ってください。手伝う人がそのどちらかを必要とすることはありません。待つのが安全な選択です。", "Not in your contacts. Compare the whole address with the person, group by group: a program can replace a copied address with one that starts and ends the same.": "連絡先にないアドレスです。相手と一緒に、アドレス全体をグループごとに照合してください。コピーしたアドレスを、最初と最後が同じ別のアドレスにすり替えるプログラムがあります。", "You did not start this verification": "この確認はあなたが始めたものではありません", "Tick the box first, or choose Later.": "先にチェックを入れるか、「後で」を選んでください。", "Take turns: each of you must hear words you did not read yourself.": "交互に読んでください。お互いに、自分で読んでいない単語を聞く必要があります。", "Show": "表示", "Another channel with this person": "この相手との別のチャネル", "The other side is not connected": "相手が接続していません", "There are two ways to close this channel.": "このチャネルを閉じる方法は2つあります。", "1. Wait for it to reconnect": "1. 相手の再接続を待つ", "2. Close alone now": "2. 今すぐ単独で閉じる", "I will wait": "待つ", "Your share comes back only after the channel's safety delay.": "あなたの分は、チャネルの安全のための待機期間の後にしか戻りません。", "Stop using Tor": "Torの使用をやめる", "Use Tor": "Torを使う", "Tor is on, but no connection has gone through it yet: Tor is still connecting, or this network blocks it.": "Torは有効ですが、まだTor経由の接続がありません。Torが接続中か、このネットワークがTorを遮断しています。", "Tor will be used the next time the wallet starts.": "次回ウォレット起動時からTorを使用します。", "Tor will no longer be used the next time the wallet starts.": "次回ウォレット起動時からTorを使用しなくなります。", "Tor is on, but no connection could be made through it: is Tor (or Tor Browser) running?": "Torは有効ですが、Tor経由の接続ができませんでした。Tor（またはTor Browser）は起動していますか？", "Your router did not open the port: your wallet stays a client.": "ルーターはポートを開きませんでした。ウォレットはクライアントのままです。", "Your router opened the port (NAT-PMP).": "ルーターがポートを開きました（NAT-PMP）。", "Your router opened the port (UPnP).": "ルーターがポートを開きました（UPnP）。", "Your router opened the port.": "ルーターがポートを開きました。", "Syncing": "同期中", "Offline": "オフライン", "No bootstrap address: this node is not looking for anyone": "開始アドレスがありません：このノードは誰も探していません", "The program contains no server address, and that is deliberate: an address hard-coded into distributed software would become a permanent dependency on whoever controls it. It is provided separately, in a file you can edit. Create q21-data/bootstrap.txt next to the program, add the line bootstrap.q21.dev:21121 to it, then restart. JOIN.md, which ships with the program, explains this step and how to add more entry points.": "プログラムにはサーバーのアドレスが含まれていません。これは意図的です：配布されるソフトウェアに刻まれたアドレスは、それを保持する者への恒久的な依存になります。アドレスは隣に置かれた、編集可能なファイルで与えます。プログラムの隣に q21-data/bootstrap.txt を作成し、bootstrap.q21.dev:21121 の行を書いてから、再起動してください。プログラムに同梱の JOIN.md（英語）に、この手順と他の入口の追加方法が書かれています。", "Hide the mining addresses": "マイニング用アドレスを畳む", "Wallet": "ウォレット", "Connecting…": "接続中…", "Balance": "残高", "Mine": "マイニング", "Receive": "受け取る", "Send": "送る", "Network": "ネットワーク", "Activity": "履歴", "Info": "情報", "Loading…": "読み込み中…", "Details": "詳細", "Close": "閉じる", "Back": "戻る", "All": "すべて", "Received": "受取", "Sent": "送金", "Type": "種別", "Date": "日付", "Reference": "参照", "Confirmations": "承認数", "Block": "ブロック番号", "Available": "利用可能", "Mining": "マイニング", "Chain": "チェーン", "Your blocks": "あなたのブロック", "Your addresses": "あなたのアドレス", "The network": "ネットワーク", "Your security": "セキュリティ", "Your machine": "あなたのマシン", "Measuring…": "測定中…", "Node unreachable": "ノードに接続できません", "Unlock": "ロック解除", "New address": "新しいアドレス", "Show more": "さらに表示", "+ Add a recipient": "+ 宛先を追加", "Review": "確認", "Send now": "確定して送る", "Close the wallet": "ウォレットを終了", "Send Q21": "Q21 を送る", "Recipient address": "宛先アドレス", "Amount (Q21)": "金額 (Q21)", "Confirm the payment": "送金の確認", "A payment is final": "送金は取り消せません", "Your machine is not mining": "マシンは探索していません", "Mining searches for the next block. It uses all CPU cores.": "マイニングは次のブロックを探します。全コアを使います。", "attempts per second": "秒あたりの試行", "Earned by mining": "マイニング報酬", "since launch, including immature rewards": "起動以降 — 成熟待ちを含む", "Blocks found": "発見ブロック", "Attempts": "試行回数", "Network hash rate": "ネットワークの計算力", "measured on your machine, live": "あなたのマシンでの実測値", "Computers connected to yours": "接続中のコンピュータ", "your direct neighbors, not the whole network": "直接の隣接ノードのみ", "The backup code is your wallet": "バックアップコードがあなたのウォレットです", "The file on this disk is only a working copy.": "このディスク上のファイルは作業用の複製にすぎません。", "Two things you must never do": "絶対にしてはいけない二つのこと", "For developers": "開発者向け", "Chain explorer": "チェーンエクスプローラ", "Access token required": "アクセストークンが必要です", "Catching up on chain history": "チェーン履歴を取得中", "Why part of the balance is immature": "残高の一部が未成熟な理由", "Why you have several": "複数ある理由", "What your machine does when this switch is on": "このスイッチが入っているとき、マシンは何をするか", "Testnet — the Q21 mined here have no value, and never will. Research software, not externally audited.": "テストネット — ここで採掘される Q21 に価値はなく、今後もありません。外部監査を受けていない研究用ソフトウェアです。", "Turn mining on": "マイニングを開始", "Turn mining off": "マイニングを停止", "This node cannot mine": "このノードはマイニングできません", "Connected": "接続済み", "Shutting down…": "終了中…", "Confirm shutdown": "終了の確認", "Click again to stop the wallet.": "もう一度クリックするとウォレットを停止します。", "Blocks verified": "検証済みブロック", "Latest block": "最新ブロック", "Recipient": "宛先", "Awaiting maturity": "成熟待ち", "State commitment": "状態フィンガープリント", "Waiting for a computer to ask for the chain": "チェーンを要求する相手を待っています", "Mining rate over the last few minutes": "直近数分のマイニング速度", "It uses all available cores.": "利用可能な全コアを使用します。", "No recipient address.": "宛先アドレスがありません。", "Each amount must be greater than zero.": "金額は必ず正の値である必要があります。", "Invalid fee. Expected a number in Q21, with at most eight decimal places.": "手数料を解釈できません。Q21 の数値 (小数点以下 8 桁まで) を入力してください。", "The node requires a token. The launcher normally passes it in the address fragment; if you opened this page manually, enter the token given to": "ノードはトークンを要求します。通常はランチャーがアドレスのフラグメントで渡します。このページを手動で開いた場合は、次に渡したトークンをここに入力してください:", "If you have just restored a wallet": "ウォレットを復元した直後の場合", ", your funds will reappear at the end of this step: they are in the chain, and your machine has not read them yet. The displayed balance is incomplete until then.": "、資金はこの工程の終わりに再表示されます。資金はチェーン上にあり、あなたのマシンがまだ読み終えていないだけです。それまで表示残高は不完全です。", "A mining reward can only be spent after a long maturity period. Until it has elapsed, the amount exists and belongs to you, but no transaction can spend it. It is counted separately rather than folded into a total that would be wrong.": "マイニング報酬は長い成熟期間を経てはじめて使用できます。期間が終わるまで、その金額は存在しあなたのものですが、どの取引でも使えません。誤った合計に紛れ込ませず、別枠で数えています。", "It searches a two-gigabyte table in memory, hundreds of thousands of times per second, looking for a value that meets the current difficulty. It is a lottery: you do not win every time, and you win more often the faster you search.": "メモリ上の 2 ギガバイトのテーブルを毎秒何十万回も探索し、その時点の難易度を満たす値を探します。これは宝くじです。毎回当たるわけではなく、速く探すほど当たりやすくなります。", "The reward for a block found is paid to an address in this wallet. It can only be spent after the maturity period.": "発見したブロックの報酬は、このウォレットのアドレスに支払われます。成熟期間の経過後にのみ使用できます。", "built": "作られます", "derivation": "導出という", "Why we don't tell you “how many miners”": "「マイナーの数」をお伝えしない理由", "Because nobody can know, and a made-up figure would be worse than no figure at all. A miner does not announce itself: it just produces blocks. Nothing distinguishes a thousand machines from one person who owns a thousand.": "誰にも知りようがなく、でっち上げた数字は数字がないより悪いからです。マイナーは名乗らず、ただブロックを置きます。千台のマシンと、千台を所有する一人とを区別する手立てはありません。", "And Q21 makes counting even harder, on purpose: your wallet uses": "さらに Q21 は意図的に集計を不可能にしています。ウォレットは報酬ごとに", "a different address for each reward": "異なるアドレスを使います", ", so that your earnings cannot be linked together. Counting miner addresses would amount to counting blocks.": "。そのため収益同士を結び付けられません。マイナーのアドレスを数えることは、ブロックを数えることと同じになります。", "What can be measured, on the other hand, cannot be faked:": "一方、測定できるものは偽装できません:", "the work actually spent": "実際に費やされた仕事量", ". It can be read from the difficulty, which adjusts so that a block is found every two minutes. Compared with what": "。これは 2 分に 1 ブロックとなるよう調整される難易度から読み取れます。それを", "your": "あなたの", "machine does, it gives your share, shown above.": "マシンと比べると、その占める割合（上に表示）になります。", "passphrase": "パスフレーズ", "This wallet's signatures rest on ML-DSA, the lattice-based scheme standardized by NIST in 2024 as FIPS 204. Q21 uses the strongest parameter set, ML-DSA-87, whose target security matches level 5 — on the order of AES-256.": "このウォレットの署名は、NIST が 2024 年に FIPS 204 として標準化した格子ベース方式 ML-DSA に基づきます。Q21 は最上位のパラメータ ML-DSA-87 を採用し、目標とする安全性はレベル 5 — AES-256 に相当します。", "This is what sets the project apart. The ECDSA signatures that protect most chains today fall to Shor's algorithm as soon as a large enough quantum computer exists; these rest on no problem that Shor's algorithm solves. The price shows in the figures above: a 2,592-byte public key and a 4,627-byte signature, where ECDSA needs a few dozen bytes.": "これがこのプロジェクトを際立たせる点です。今日ほとんどのチェーンを守る ECDSA 署名は、十分な量子計算機が現れれば Shor のアルゴリズムに屈します。こちらは Shor が解ける問題に依存していません。その代償は上の数字に表れます: 公開鍵 2,592 バイト、署名 4,627 バイト。ECDSA なら数十バイトです。", "The core does not implement this scheme itself: writing your own lattice-based signature would be professional malpractice. It plugs in an existing, widely used implementation, which has not yet had a formal external audit.": "コア自身はこの方式を実装しません。格子署名を自作することは専門家として許されない過ちです。既存の広く使われている実装を組み込んでいます。正式な外部監査はまだ受けていません。", "The node serves a JSON-RPC API at": "ノードは次の場所で JSON-RPC API を提供します:", "lists the methods. The session access token is sent as": "がメソッドを列挙します。セッションのアクセストークンは次の形式で送ります:", "; it never leaves this page. Nothing else is written to the browser except the token and the language choice, both cleared when the tab closes. The explorer and the wallet are served by the same process, on the same port, with no external resource.": "。これはこのページから外に出ません。ブラウザに書き込まれるのはこれと言語の選択だけで、どちらもタブを閉じると消えます。エクスプローラとウォレットは同一プロセス・同一ポートで提供され、外部リソースは一切使いません。", "This wallet is served by a node running in the window the launcher opened. This button asks it to shut down cleanly: it writes out the mempool, the state snapshot and the wallet, then exits.": "このウォレットは、ランチャーが開いたウィンドウで動くノードが提供しています。このボタンはノードに正常終了を求めます: 保留中の取引プール、状態のスナップショット、ウォレットを書き出してから制御を返します。", "This is the recommended way to stop. Closing the launcher window also works.": "これが推奨される停止方法です。ランチャーのウィンドウを閉じても構いません。", "works too, but Windows then asks its own question — “Terminate batch job (Y/N)?”: answer": "も使えますが、その場合 Windows が独自の確認 —「バッチ ジョブを終了しますか (Y/N)?」— を出します。次のように答えてください:", "; everything has already been saved by then.": "。その時点ですべて保存済みです。", "— everything your node has verified, browsable without trusting anyone.": "— あなたのノードが検証したすべてを、誰も信頼することなく閲覧できます。", "Copy": "コピー", "copy": "コピー", "Save": "保存", "Name": "名前を付ける", "Rename": "名前を変更", "unnamed": "名前なし", "used": "使用済み", "Full history": "完全な履歴", "Q21 issued to date": "これまでに発行された Q21", "Signature scheme": "署名方式", "Unspent outputs": "未使用額", "Total held": "保有総額", "available and pending combined": "利用可能分と待機分の合計", "across the whole chain, all holders combined": "チェーン全体、全保有者の合計", "Mining requires a wallet: without one, the reward would go nowhere.": "マイニングにはウォレットが必要です。ないと報酬の宛先がありません。", "testnet": "テストネット", "mining": "マイニング", "attempts/s": "回試行/秒", "Wallet closed": "ウォレットを終了しました", "The amount must be greater than zero.": "金額は正の値である必要があります。", "The fee cannot be negative.": "手数料を負の値にはできません。", "Invalid amount. Expected a number in Q21, with at most eight decimal places.": "金額を解釈できません。Q21 の数値 (小数点以下 8 桁まで) を入力してください。", "An additional amount is invalid. Expected a number in Q21.": "追加の金額を解釈できません。Q21 の数値を入力してください。", "An additional recipient has no address. Remove the row or fill it in.": "追加の宛先にアドレスがありません。行を削除するか入力してください。", "the network cannot be measured yet": "ネットワークはまだ測定できません", "at this rate, you produce most of the recent blocks": "このペースでは、最近のブロックの大半をあなたが生成しています", "resistant to quantum computers — see below": "量子コンピュータに耐性 — 下記を参照", "a unique fingerprint of all the money in existence: two nodes at the same height show the same value — your proof that you are on the real chain, without trusting anyone": "存在するすべての通貨の一意な署名。同じ高さの二つのノードは同一の値を示します — 誰も信用せずに本物のチェーン上にいるという証拠です", "incomplete figure, see the warning above": "不完全な数値です。上の警告を参照してください", "turn mining on to see your share": "自分の位置を知るにはマイニングを開始してください", "measuring speed": "速度を測定中", "time left unknown": "所要時間は不明", "stopped": "停止中", "· no computer reachable": "· 接続可能なコンピュータなし", "the browser blocked copying": "ブラウザがコピーを拒否しました", "copied": "コピーしました", "access token missing or rejected": "アクセストークンがないか拒否されました", "Your machine is looking for a block": "マシンがブロックを探しています", "Q21 — wallet": "Q21 — ウォレット", "access token": "アクセストークン", "Fee": "手数料", "pending": "保留中", "Not enough blocks yet to measure anything. At least two are needed, spread out in time.": "測定に足るブロックがまだありません。時間を空けた 2 つ以上が必要です。", "The node has saved its state and stopped. You can close this tab; the black window will close by itself.": "ノードは状態を書き出して停止しました。このタブを閉じて構いません。黒いウィンドウは自動的に閉じます。", "This link has already been used, or has expired. Start the wallet again to get a new one.": "このリンクはすでに使用済みか、期限切れです。ウォレットを再起動して新しいリンクを取得してください。", "Could not reach the node: access token missing or rejected": "ノードに問い合わせできません: アクセストークンがないか拒否されました", "No movement of this type in the history searched.": "検索した履歴に、この種類の入出金はありません。", "Your address": "あなたのアドレス", "Which address should I give?": "どのアドレスを伝えればよいですか?", "Copy the address": "アドレスをコピー", "See it in the explorer": "エクスプローラーで見る", "Explorer": "エクスプローラー", "The “New address” button below creates one.": "下の「新しいアドレス」ボタンで作成できます。", "Show older movements": "それ以前の入出金を表示", "INCOMPLETE history: the body of some blocks of the active chain could not be read, and what they contained does not appear here. This is not a loss of funds - the balance itself stays correct. Restart the node: it will request these blocks from the network again.": "履歴が不完全です:アクティブなチェーンの一部のブロック本体を読み取れなかったため、その内容はここに表示されていません。資金が失われたわけではなく、残高自体は正確です。ノードを再起動すると、これらのブロックをネットワークから再取得します。", "Full history: the address index covers the whole chain.": "完全な履歴:アドレス・インデックスがチェーン全体をカバーしています。", "Full history: the search went all the way back to genesis.": "完全な履歴:ジェネシスブロックまで遡って検索しました。", "Partial history. This node has no index by address: the search stops at the height shown.": "部分的な履歴です。このノードにはアドレス・インデックスがないため、検索は表示された高さで止まります。", "Gather my small coins": "小さなコインをまとめる", "One transaction gathers up to a hundred of your smallest coins into a single one, paid to yourself. After the next block, send again; if the amount still needs too many coins, gather once more.": "1回の取引で、最も小さなコインを最大100枚まとめて1枚にし、自分自身に送ります。次のブロックの後にもう一度送金してください。まだコインが多すぎる場合は、もう一度まとめてください。", "Gathering…": "まとめています…", "Wait for the next block — about two minutes — then send your payment again.": "次のブロック（約2分）を待ってから、もう一度送金してください。", "The coins could not be gathered: ": "コインをまとめられませんでした: ", "Channels": "チャネル", "Payment channels": "ペイメントチャネル", "Peer": "相手", "Capacity": "容量", "Arriving": "受取中", "opening": "開設中", "waiting for confirmations": "承認待ち", "open": "開通", "closing": "閉鎖中", "funds returning after a delay": "待機期間の後に資金が戻ります", "closed: the peer cheated and lost its share": "閉鎖済み: 相手が不正を試み、その取り分を失いました", "closed": "閉鎖済み", "payment settling": "支払い処理中", "not connected": "未接続", "Pay": "支払う", "The wallet is shutting down: nothing new leaves it. Try again once it has restarted.": "ウォレットは終了処理中のため、新しい送金は行われません。再起動してからもう一度お試しください。", "Payment channels are not active on this network yet.": "このネットワークでは、ペイメントチャネルはまだ有効になっていません。", "This node does not run payment channels.": "このノードはペイメントチャネルを動かしていません。", "A payment is already in flight in this channel. Wait a few seconds for it to settle, then pay again.": "このチャネルではすでに支払いが処理中です。完了するまで数秒待ってから、もう一度支払ってください。", "Your balance in this channel is too low for this amount.": "このチャネルの残高では、この金額に足りません。", "Your available balance is too low for this channel and its funding fee.": "利用可能残高が、このチャネルと開設手数料に足りません。", "This channel is reconnecting to its peer. Try again in a few seconds.": "このチャネルは相手と再接続中です。数秒後にもう一度お試しください。", "This channel is not open: it can no longer carry payments.": "このチャネルは開通していないため、支払いには使えません。", "The node already has as many channels in progress as it allows. Wait for one to open, or close one.": "このノードは、許容する数のチャネルをすでに処理中です。どれかが開通するのを待つか、1 つ閉じてください。", "This channel no longer exists on the node.": "このチャネルはノード上にもう存在しません。", "Could not reach the node. Is the wallet still running?": "ノードに接続できません。ウォレットはまだ動いていますか?", "Payment channels are not active yet": "ペイメントチャネルはまだ有効ではありません", "No activation block has been set for this network yet.": "このネットワークでは、有効化のブロックはまだ決まっていません。", "Nothing to do until then: this tab offers channels by itself once they are active.": "それまでは何もする必要はありません。有効になると、このタブで自動的にチャネルを利用できるようになります。", "If the peer disappears, your funds stay recoverable: closing without it returns them after a delay.": "相手がいなくなっても、資金は取り戻せます。相手なしで閉じると、待機期間の後に戻ります。", "Channels unavailable": "チャネルを利用できません", "Channel not prepared": "チャネルを準備できませんでした", "Invalid capacity. Expected a number in Q21, with at most eight decimal places.": "容量を解釈できません。Q21 の数値 (小数点以下 8 桁まで) を入力してください。", "The capacity must be greater than zero.": "容量は正の値である必要があります。", "Funding fee, on the chain": "開設手数料 (チェーン上)", "Locked in the channel": "チャネルに預ける額", "Opening…": "開設中…", "✓ Opening requested": "✓ 開設を依頼しました", "Channel not opened": "チャネルを開設できませんでした", "Close without the peer…": "相手なしで閉じる…", "A channel payment is final": "チャネルでの支払いは取り消せません", "It reaches the peer at once, with no fee, and cannot be taken back once settled. Re-read the amount: it is the only check you have left.": "支払いは手数料なしで即座に相手に届き、確定した後は取り戻せません。金額を読み直してください。残された確認はそれだけです。", "Left in the channel": "チャネルの残り", "Pay now": "確定して支払う", "Closing fee": "閉鎖手数料", "Your balance in the channel": "チャネル内のあなたの残高", "Close the channel": "チャネルを閉じる", "Closing ends the channel": "閉じるとチャネルは終了します", "Both balances go back to the chain in one transaction agreed with the peer. Your share joins your available balance once a block confirms it, about two minutes later: a closing agreed with the peer has no delay.": "双方の残高は、相手と合意した 1 つの取引でチェーンに戻ります。あなたの取り分は、ブロックで承認されると (約 2 分後) 利用可能残高に加わります。相手と合意して閉じる場合、待機期間はありません。", "Close now": "今すぐ閉じる", "Close without the peer": "相手なしで閉じる", "Use this only if the peer is gone": "相手がいなくなった場合にだけ使ってください", "Your node puts the latest state of the channel on the chain by itself. The peer's share goes back to it; yours comes back once the delay has passed.": "あなたのノードが、チャネルの最新の状態を単独でチェーンに載せます。相手の取り分は相手に戻り、あなたの取り分は待機期間の後に戻ります。", "Paying…": "支払い中…", "✓ Payment settled": "✓ 支払いが確定しました", "It reached the peer at once, and can no longer be undone.": "支払いは即座に相手に届き、もう取り消すことはできません。", "Payment pending": "支払いは保留中です", "The peer went offline during the payment. It completes on its own when the peer reconnects.": "支払いの途中で相手がオフラインになりました。相手が再接続すると自動的に完了します。", "The peer has not confirmed it yet. It completes on its own, even after a reconnection: the balances above show it once it does.": "相手はまだ確認していません。再接続後であっても自動的に完了し、完了すると上の残高に反映されます。", "Closing…": "閉鎖中…", "The peer went offline during the closing. It completes on its own when the peer reconnects.": "閉鎖の途中で相手がオフラインになりました。相手が再接続すると自動的に完了します。", "✓ Closing requested": "✓ 閉鎖を依頼しました", "Payment not made": "支払いは行われませんでした", "Channel not closed": "チャネルは閉じられませんでした", "Amount": "金額", "Total debited": "引き落とし合計", "Balance after": "処理後の残高", "Payment not prepared": "支払いを準備できませんでした", "No funds have moved.": "資金は動いていません。", "Channel": "チャネル", "Not a verified contact": "検証済みの連絡先ではありません", "Contacts": "連絡先", "Your name for this contact": "この連絡先の呼び名", "Found by": "検索方法", "Their registered name": "登録名", "Their identity address": "相手のアイデンティティアドレス", "Add": "追加", "My identity": "自分のアイデンティティ", "Check": "確認", "closed · funds returned": "閉鎖済み · 資金返却済み", "✓ verified": "✓ 検証済み", "not verified": "未検証", "connected": "接続中", "Verify": "検証", "Connect": "接続", "Confirm the removal": "削除を確定", "Remove": "削除", "Contact": "連絡先", "Contact not added": "連絡先を追加できませんでした", "✓ Contact added": "✓ 連絡先を追加しました", "Verify it with words read aloud before paying it: until then, nothing proves who holds this identity.": "支払う前に、声に出して読む単語で検証してください。それまでは、このアイデンティティを誰が持っているかを証明するものはありません。", "Four words are enough between people who know each other's voice; take six for a large amount or someone you have never heard.": "互いの声を知っている相手なら4語で十分です。高額の場合や声を聞いたことのない相手には6語を選んでください。", "4 words": "4語", "6 words": "6語", "✓ Connected": "✓ 接続しました", "Calling this contact…": "この連絡先に接続中…", "Looking for this contact…": "この連絡先を探しています…", "Verification started": "検証を開始しました", "registered": "登録済み", "Name not checked": "名前を確認できませんでした", "Enter the name you want.": "希望する名前を入力してください。", "Names are not open yet": "名前はまだ利用できません", "No opening block has been set for this network yet.": "このネットワークではまだ開始ブロックが決まっていません。", "Name taken": "使用済みの名前", "This name is already taken.": "この名前はすでに使われています。", "Name too close to another": "他の名前に似すぎています", "It could be mistaken for a name already registered:": "登録済みの次の名前と取り違えられるおそれがあります：", "The price is destroyed": "代金は消滅します", "Registering takes two transactions, confirmed in the next blocks.": "登録には2つのトランザクションが必要で、次のブロックで承認されます。", "Name to register": "登録する名前", "Price, destroyed": "代金（消滅）", "Network fee": "ネットワーク手数料", "Register for good": "確定して登録", "✓ Registration sent": "✓ 登録を送信しました", "The name shows as registered once a block confirms it, usually within a few minutes.": "ブロックで承認されると登録済みと表示されます。通常は数分以内です。", "With": "相手", "The words did not match": "単語が一致しませんでした", "Do not pay this peer: someone may stand between the two of you. No other verification is accepted on this connection until it reconnects.": "この相手に支払わないでください。2人の間に誰かが入り込んでいる可能性があります。再接続するまで、この接続では他の検証を受け付けません。", "Hide": "隠す", "waiting": "待機中", "Verification under way": "検証中", "The two wallets are drawing the words together. They appear here within a few seconds.": "2つのウォレットが一緒に単語を決めています。数秒以内にここに表示されます。", "Read these words aloud": "これらの単語を読み上げてください", "Both screens must show the same words, in the same order, in the same language. Read them to each other by phone or face to face.": "両方の画面に、同じ単語が同じ順序・同じ言語で表示されている必要があります。電話または対面で互いに読み上げてください。", "The words differ": "単語が違う", "The words match": "単語が一致する", "Not saved": "保存できませんでした", "Give this contact a name: the one you will see.": "この連絡先に、自分が見る名前を付けてください。", "✓ Contact verified": "✓ 連絡先を検証しました", "Payments to this contact no longer ask for the extra tick.": "この連絡先への支払いでは、追加のチェックが不要になります。", "This name is too close to a name already registered: it could be mistaken for it.": "この名前は登録済みの名前に似すぎていて、取り違えられるおそれがあります。", "This wallet already holds three names, the most allowed.": "このウォレットはすでに上限の3つの名前を持っています。", "Names are not open on this network yet.": "このネットワークではまだ名前を利用できません。", "Not a valid name: 3 to 30 characters, lowercase letters, digits and hyphens, the hyphen neither first nor last.": "無効な名前です。3〜30文字の小文字・数字・ハイフンで、ハイフンは先頭と末尾に使えません。", "No one has registered this name.": "この名前は誰も登録していません。", "This is your own wallet.": "これはあなた自身のウォレットです。", "This contact is not connected. Connect it first.": "この連絡先は接続されていません。先に接続してください。", "This contact runs an older version, which cannot verify contacts.": "この連絡先は、連絡先を検証できない古いバージョンを使っています。", "None of your peers knows where this contact listens yet. Try again in a minute.": "この連絡先の待ち受け先を知っているピアはまだいません。1分後にもう一度お試しください。", "A verification is already under way with this contact.": "この連絡先とはすでに検証中です。", "Your available balance is too low for the price and its fee.": "利用可能残高が代金と手数料に足りません。", "The name they registered on the chain. The contact is pinned to the key that owns it, for good.": "相手がチェーンに登録した名前です。連絡先は、その名前を所有する鍵に永久に固定されます。", "A peer connected right now, by the key its session proved.": "現在接続中の相手を、そのセッションが証明した鍵で追加します。", "No connected peer to add: every connected peer is already a contact, or none is connected.": "追加できる接続中の相手はいません。全員がすでに連絡先か、誰も接続していません。", "The identity address they gave you, starting with the network's prefix.": "相手から受け取った、ネットワークの接頭辞で始まるアイデンティティアドレスです。", "Enter the name they registered.": "相手が登録した名前を入力してください。", "Choose a connected peer.": "接続中の相手を選んでください。", "Enter their identity address.": "相手のアイデンティティアドレスを入力してください。", "Contact not removed": "連絡先は削除されませんでした", "Contact not connected": "連絡先に接続できませんでした", "Verification not started": "検証を開始できませんでした", "Registering…": "登録中…", "Name not registered": "名前を登録できませんでした", "a peer": "相手", "via Tor": "Tor経由", "No peer connected: this node cannot know whether it is up to date.": "接続中のピアがありません。このノードは最新かどうか判断できません。", "Up to date with the known peers.": "既知のピアと同期済みです。", "Synchronization in progress. The balances shown are incomplete.": "同期中です。表示中の残高は不完全です。", "name registration": "名前の登録", "to my identity address": "自分のアイデンティティアドレスへ", "Funds on your identity address": "アイデンティティアドレスに資金があります", "On the identity address": "アイデンティティアドレス上", "They do not count in your balance. The next name you register uses them first; or bring them back now, less a network fee.": "これらは残高に含まれません。次に名前を登録するときに優先して使われます。または、ネットワーク手数料を差し引いて今すぐ残高に戻せます。", "Bring them back to my balance": "残高に戻す", "✓ On its way back": "✓ 戻しています", "It joins your balance once a block confirms it.": "ブロックで承認されると残高に加わります。", "Not brought back": "戻せませんでした", "Nothing is left on your identity address.": "アイデンティティアドレスには何も残っていません。", "What is left on your identity address is smaller than the fee to bring it back.": "アイデンティティアドレスの残額は、戻すための手数料より少額です。", "Find someone by their name": "名前で相手を探す", "Check together with words read aloud": "読み上げた言葉で一緒に確認する", "Pay in a second": "一瞬で支払う", "Search": "検索", "their name": "相手の名前", "Amount to set aside (Q21)": "確保する金額 (Q21)", "You can send": "送れる額", "They can send": "相手が送れる額", "Set aside": "取り置き額", "Archives": "アーカイブ", "State": "状態", "My name": "自分の名前", "Other ways to add someone": "ほかの追加方法", "Check with words": "言葉で確認", "Type the name they gave you.": "教えてもらった名前を入力してください。", "Being registered": "登録中", "This name is being registered right now. Try again in a few minutes.": "この名前はいま登録中です。数分後にもう一度お試しください。", "Not found": "見つかりません", "No one has registered this name. Check the spelling with them.": "この名前は誰も登録していません。相手に綴りを確認してください。", "Registered on the chain": "チェーンに登録済み", "This is your own name.": "これはあなた自身の名前です。", "Add to my contacts": "連絡先に追加", "Next: connect, then make sure it is really them with words read aloud.": "次は接続して、読み上げた言葉で本人か確かめましょう。", "The words appear on both screens within a few seconds, in a box that stays in view.": "数秒以内に、両方の画面の見える位置の枠に言葉が表示されます。", "My identity address": "自分のアイデンティティアドレス", "The long form of your names, for those who add you without them. It is not an address to pay: funds sent to it do not show in your balance.": "名前を使わずにあなたを追加する人のための、名前の長い形です。支払い用のアドレスではありません。ここに送られた資金は残高に表示されません。", "Change, in grey": "おつり（灰色）", "A payment almost never spends a coin of the exact size: the wallet spends a bigger one, and the difference comes back to it as change, like a bill handed back. On a payment, the grey amount under Received is that change: your own money coming back, not money received. Sent is what actually left the wallet, fee included.": "支払いでちょうどの大きさのコインを使うことはほとんどありません。ウォレットは大きめのコインを使い、差額はおつりとして戻ります。支払いの行で「受取」の下に灰色で表示される金額はこのおつりで、受け取ったお金ではなく自分のお金が戻ってきたものです。「送金」が実際にウォレットから出た額（手数料込み）です。", "change back": "おつり", "Later": "後で", "Private channel": "プライベートチャネル", "Pay the people close to you in a second, almost without fees.": "身近な人に、ほぼ手数料なしで一瞬で支払えます。", "My names": "私の名前", "Your name": "あなたの名前", "Funds set aside for this channel": "このチャネルに取り置く資金", "Open the channel": "チャネルを開く", "All my channels": "すべてのチャネル", "Every channel in use, also with peers who are not in your contacts.": "使用中のすべてのチャネル。連絡先にない相手とのものも含みます。", "Month": "月", "Year": "年", "Closed on": "閉鎖日", "Put in": "預け入れ", "Paid or received": "支払い・受け取り", "Came back": "戻った額", "Closed channels, kept for good. Their funds are back in your balance; each close also shows in the Activity.": "閉じたチャネルはずっと保存されます。資金は残高に戻っており、各閉鎖は「履歴」にも表示されます。", "What is a private channel?": "プライベートチャネルとは?", "Opening fee": "開設手数料", "Ready after": "利用可能まで", "This copy of the wallet is older than the channel": "このウォレットのコピーはチャネルより古いものです", "It was probably restored from an older backup. Nothing can be paid or closed from it: that would risk your funds.": "おそらく古いバックアップから復元されたものです。このコピーからは支払いも閉鎖もできません。資金を危険にさらすためです。", "Reconnecting with the other side: payments resume in a few seconds.": "相手と再接続中です。数秒で支払いが再開します。", "They can send you": "相手から受け取れる額", "In the channel": "チャネル内の合計", "If the closing was interrupted by a lost connection, this finishes it.": "接続が切れて閉鎖が中断された場合は、これで完了します。", "Then it moves to the Archives, below.": "その後、下の「アーカイブ」に移ります。", "This contact cannot be reached right now: their wallet must be open.": "この連絡先には今は届きません。相手のウォレットが開いている必要があります。", "Is it really them? Call them, or meet them: both screens show the same words. Read them to each other, then say whether they match.": "本当にその人ですか? 電話するか会ってください。両方の画面に同じ言葉が表示されます。互いに読み上げて、一致するか答えてください。", "Never compare them by a message sent from this computer. Four words are enough between people who know each other's voice; take six for a large amount or someone you have never heard.": "このコンピューターから送るメッセージで比べてはいけません。互いの声を知っている間柄なら4語で十分です。高額の場合や声を聞いたことのない相手なら6語にしてください。", "The connection with this contact is not ready for a channel yet. Try again in a few seconds.": "この連絡先との接続は、まだチャネルの準備ができていません。数秒後にもう一度お試しください。", "How much to set aside? It is the most you can send them; what you do not send comes back to you when the channel closes.": "いくら取り置きますか? これが相手に送れる上限です。送らなかった分はチャネルを閉じると戻ってきます。", "Choose a contact, or find someone by their name: a channel opens with a person you have checked.": "連絡先を選ぶか、名前で相手を探してください。チャネルは確認済みの相手と開きます。", "Remove this contact": "この連絡先を削除", "In this channel": "このチャネルでの取引", "No payment yet.": "まだ支払いはありません。", "you paid": "支払い", "you received": "受け取り", "All months": "すべての月", "All years": "すべての年", "No channel closed in this period.": "この期間に閉じたチャネルはありません。", "No closed channel yet.": "閉じたチャネルはまだありません。", "To": "宛先", "Closing fee, high so that it gets through": "閉鎖手数料 (確実に通るよう高め)", "paid by the side that opened the channel": "チャネルを開いた側が負担", "A closing agreed with the peer is faster and costs less: if it may come back, wait for it.": "相手と合意した閉鎖のほうが速く、費用も少なくて済みます。相手が戻ってくる可能性があるなら待ってください。", "to verify": "要確認", "no channel": "チャネルなし", "No contact yet. Find someone by their name, then check with them that it is really them.": "連絡先はまだありません。名前で相手を探し、本人であることを一緒に確認してください。", "Already in your contacts.": "すでに連絡先にあります。", "+ Create my name": "+ 名前を作成", "+ Another name": "+ 別の名前", "Bring them back to my balance…": "残高に戻す…", "Back to your balance": "残高に戻る額", "Bring them back": "戻す", "This copy of the wallet is older than the channel: nothing can be paid or closed from it. The other side closes the channel, and your share comes back by itself.": "このウォレットのコピーはチャネルより古いため、支払いも閉鎖もできません。相手がチャネルを閉じ、あなたの取り分は自動的に戻ります。", "The network fee rose since you confirmed it: nothing was sent. Check the new fee, then confirm again.": "確認後にネットワーク手数料が上がったため、何も送信していません。新しい手数料を確認して、もう一度確定してください。", "Closed without the other side: your share comes back after the safety delay. Nothing to do.": "相手なしで閉じました。あなたの取り分は安全のための待機期間の後に戻ります。何もする必要はありません。", "The other side broadcast an old state of the channel: the whole channel comes back to you once this is confirmed.": "相手がチャネルの古い状態を送信しました。これが承認されると、チャネルの全額があなたに戻ります。", "The channel is closing. Your share comes back to your balance by itself: nothing to do.": "チャネルを閉じています。あなたの取り分は自動的に残高に戻ります。何もする必要はありません。", "Closing in progress": "閉鎖中", "Open a private channel": "プライベートチャネルを開く", "Open this wallet regularly while the channel is open: it checks that the other side plays fair.": "チャネルが開いている間は定期的にこのウォレットを開いてください。相手が不正をしていないか確認します。", "This copy of the wallet is older than the channel: nothing can be paid from it.": "このウォレットのコピーはチャネルより古いため、支払いはできません。", "Your node has put the latest state on the chain. This panel shows the closing until your share is back in your wallet.": "ノードが最新の状態をチェーンに載せました。あなたの取り分がウォレットに戻るまで、このパネルで閉鎖の進み具合を表示します。", "The peer has the closing to sign. The closing transaction then waits for a block, and this panel follows it until the funds are back.": "相手が閉鎖に署名します。閉鎖取引はその後ブロックを待ち、資金が戻るまでこのパネルで追跡します。", "The people close to you find you by typing one of these names.": "身近な人は、これらの名前のいずれかを入力してあなたを見つけます。", "Choose your name: it is what the people close to you will type to find you. It is yours for life.": "名前を選んでください。身近な人があなたを見つけるために入力する名前です。生涯あなたのものです。", "This computer's clock seems late": "このコンピューターの時計が遅れているようです", "Several peers sent blocks dated in this computer's future, and they were refused. A clock running late cuts the wallet off from the network. Set this computer to the right time (automatic time), then restart the wallet.": "複数の相手から、このコンピューターにとって未来の日時のブロックが届き、拒否されました。時計が遅れているとウォレットはネットワークから切り離されます。このコンピューターを正しい時刻 (自動設定) に合わせてから、ウォレットを再起動してください。", "Type the code from your sheet.": "用紙のコードを入力してください。", "Not checked": "確認できませんでした", "Coins gathered": "まとめるコイン", "Back to you, in one coin": "1枚のコインとして戻る額", "Gather them": "まとめる", "When the other side reconnects, or when its holder closes it, the channel closes with its latest balances, and your share comes back to your balance by itself. Leave this wallet open until then.": "相手が再接続するか、相手がチャネルを閉じると、最新の残高でチャネルが閉じられ、あなたの取り分は自動的に残高に戻ります。それまでこのウォレットを開いたままにしてください。", "The other side seems to run an older copy of this channel": "相手はこのチャネルの古いコピーを使っているようです", "older copy": "古いコピー", "The other side is not reachable right now": "相手には今つながりません", "Its wallet must be open and connected: a computer asleep or closed drops the connection. Your funds stay in the channel, safe; you pay as soon as it is back.": "相手のウォレットが開いて接続されている必要があります。スリープ中や閉じたコンピューターでは接続が切れます。資金はチャネル内で安全に保たれ、相手が戻ればすぐに支払えます。", "Connect again": "再接続する", "The other side is not reachable right now: its wallet must be open and connected. Nothing was sent; pay again once it is back.": "相手には今つながりません。相手のウォレットが開いて接続されている必要があります。何も送信していません。相手が戻ったら、もう一度支払ってください。", "Coins are being added to this channel: payments and closes resume once the addition is buried in the chain, a few blocks.": "このチャネルにQ21を追加中です。追加がチェーンに埋まると(数ブロック)、支払いと閉鎖を再開できます。", "The other side's wallet cannot take an addition yet: it needs version 0.5.5 or later.": "相手のウォレットはまだ追加を受け付けられません。バージョン0.5.5以降が必要です。", "The other side made a payment at the same moment, which went first. Nothing was added: add again.": "相手が同時に支払いを行い、そちらが先に処理されました。何も追加されていません。もう一度追加してください。", "A payment is still settling in this channel. Try again in a few seconds.": "このチャネルでは支払いがまだ処理中です。数秒後にもう一度お試しください。", "adding Q21": "Q21を追加中", "Your last addition crossed a payment from the other side and was not made. You can add again.": "前回の追加は相手の支払いと重なったため、行われませんでした。もう一度追加できます。", "Add Q21": "Q21を追加", "Adding Q21 to the channel": "チャネルにQ21を追加中", "The other side is adding Q21 to the channel": "相手がチャネルにQ21を追加中", "Waiting for the other side to sign it.": "相手の署名を待っています。", "Signed by both sides. Waiting for a block to include it.": "双方が署名しました。ブロックに取り込まれるのを待っています。", "Payments in this channel pause until it is buried in the chain, then resume by themselves. Nothing to do.": "チェーンに埋まるまでこのチャネルの支払いは一時停止し、その後自動的に再開します。操作は不要です。", "you added to the channel": "チャネルに追加しました", "the other side added to the channel": "相手がチャネルに追加しました", "Add Q21 to this channel": "このチャネルにQ21を追加", "Amount to add (Q21)": "追加する金額(Q21)", "It comes from your available balance. Once the addition is buried in the chain, a few blocks, you can send that much more in this channel; payments pause until then.": "利用可能残高から差し引かれます。追加がチェーンに埋まると(数ブロック)、このチャネルでその分多く送れるようになります。それまで支払いは一時停止します。", "Addition not prepared": "追加を準備できませんでした", "This copy of the wallet is older than the channel: nothing can be added from it.": "このウォレットのコピーはチャネルより古いため、ここから追加はできません。", "Coins are being added to this channel already. Wait until the addition is buried.": "このチャネルにはすでにQ21を追加中です。追加が埋まるまでお待ちください。", "Your available balance is too low for this amount and the fee.": "この金額と手数料に対して利用可能残高が不足しています。", "Confirm the addition": "追加を確認", "An addition goes through the chain": "追加はチェーンを経由します", "Its coins leave your available balance now. Payments in this channel pause until it is buried in the chain, a few blocks; the channel stays the same, with the same person.": "追加分は今すぐ利用可能残高から出ます。チェーンに埋まるまで(数ブロック)このチャネルの支払いは一時停止します。チャネルも相手も変わりません。", "Amount added": "追加額", "Fee, on the chain": "手数料(チェーン上)", "In the channel afterwards": "追加後のチャネル内", "You can send afterwards": "追加後に送れる額", "Add now": "今すぐ追加", "Adding…": "追加中…", "✓ Addition under way": "✓ 追加を進めています", "Both sides signed it; it now waits for the chain. This panel follows it until payments resume.": "双方が署名し、チェーンを待っています。支払いが再開するまで、このパネルで経過を表示します。", "✓ Addition sent": "✓ 追加を送信しました", "The other side has not signed it yet: it completes on its own when it does.": "相手はまだ署名していません。署名されれば自動的に完了します。", "Nothing added": "何も追加されていません", "Kept to close it alone, comes back to you": "単独で閉じるために確保(後で戻ります)", "You can send in it": "このチャネルで送れる額", "The side that opened the channel keeps a tiny amount in it to be able to close it alone: send a little less.": "チャネルを開いた側は、単独で閉じられるようにごく少額を残しておきます。少し少なめに送ってください。", "Number of tries your computer made to find a block": "ブロックを見つけるためにこのコンピューターが試した回数", "Last block": "最新のブロック", "Mining memory": "マイニングのメモリ", "Memory that mining uses; it grows a little about every 2 months": "マイニングが使うメモリです。約 2 か月ごとに少し増えます", "Catching up with the network": "ネットワークに追いついています", "just now": "たった今", "since launch": "起動以降", "Tor is off": "Tor はオフです", "Other computers on the network see your internet address. Turn Tor on to stay anonymous.": "ネットワーク上の他のコンピューターから、あなたのインターネットアドレスが見えます。匿名でいるには Tor をオンにしてください。", "You are anonymous with Tor": "Tor で匿名になっています", "Your connection goes through Tor: no one can see your internet address or know where you are.": "接続は Tor を経由します。誰もあなたのインターネットアドレスを見ることも、居場所を知ることもできません。", "Tor is already included in the wallet: nothing to install, it starts by itself.": "Tor はウォレットに含まれています。インストールは不要で、自動的に起動します。", "On this computer, the wallet uses the Tor already installed: the Tor service, or Tor Browser left open.": "このコンピューターでは、すでにインストールされている Tor を使います。Tor サービス、または開いたままの Tor Browser です。", "The change applies the next time the wallet starts.": "変更は次回の起動時に反映されます。", "You use the network": "ネットワークを利用しています", "Your wallet connects to others to work. That is all it needs.": "ウォレットは他のコンピューターにつながって動作します。それだけで、すべてができます。", "A node is a computer that welcomes the others. The more there are, the stronger and more independent Q21 is.": "ノードとは、他のコンピューターを受け入れるコンピューターです。ノードが多いほど、Q21 は強く、独立したものになります。", "Your internet address will be visible: turn Tor on just above to hide it.": "あなたのインターネットアドレスが見えるようになります。隠すには、すぐ上で Tor をオンにしてください。", "With Tor, no one knows where you are. The change applies the next time the wallet starts.": "Tor を使えば、誰もあなたの居場所を知りません。変更は次回の起動時に反映されます。", "You are a hidden node": "隠れたノードです", "You are a node": "ノードになっています", "Others can also connect to you: you make the network stronger while staying anonymous. Thank you!": "他のコンピューターもあなたに接続できます。匿名のまま、ネットワークを強くしています。ありがとうございます!", "Others can also connect to you: you make the network stronger. Thank you!": "他のコンピューターもあなたに接続できます。ネットワークを強くしています。ありがとうございます!", "Become a node": "ノードになる", "Stop being a node": "ノードをやめる", "Your wallet will be a node the next time it starts.": "次回の起動時からノードになります。", "Your wallet will stop being a node the next time it starts.": "次回の起動時からノードではなくなります。", "Your blocks leave from your internet address. Turn Tor on to mine discreetly.": "見つけたブロックは、あなたのインターネットアドレスから送られます。目立たずにマイニングするには Tor をオンにしてください。", "Connected to 1 node through Tor": "Tor 経由で 1 つのノードに接続中", "With this code, you get your whole wallet back — addresses and funds — on any computer: Windows, Mac, Linux or Raspberry Pi. Just choose “I already have a backup code”.": "このコードがあれば、アドレスも資金も含めてウォレット全体を、どのコンピューターでも取り戻せます。Windows、Mac、Linux、Raspberry Pi に対応しています。「I already have a backup code」(バックアップコードを持っています)を選ぶだけです。", "If a private channel was open, your share comes back to your balance when the other person closes it. They close at the state they choose: a restored wallet can no longer contest an older one.": "プライベートチャネルが開いていた場合も、相手が閉じるとあなたの分は残高に戻ります。どの状態で閉じるかは相手が選びます。復元したウォレットは、より古い状態に異議を唱えられません。", "Never take a photo of this code and never save it online: anyone who reads it can take your funds. Do not confuse it with your": "このコードを写真に撮ったり、オンラインに保存したりしないでください。読んだ人は誰でもあなたの資金を持ち出せます。また、次のものと混同しないでください:", ", which only protects the wallet on this computer.": "。これはこのコンピューター上のウォレットを守るだけのものです。", "Test my backup code": "バックアップコードをテストする", "The code stays on your computer and is never saved.": "コードはこのコンピューターから出ることはなく、保存もされません。", "Code from your sheet": "用紙のコード", "Test my code": "コードをテスト", "✓ Your sheet is good!": "✓ 用紙は正しいです!", "It gets this wallet back. Keep it somewhere safe, away from the computer.": "このウォレットを取り戻せます。コンピューターから離れた安全な場所に保管してください。", "Why Q21 resists quantum computers": "Q21 が量子コンピューターに強い理由", "Give this address to the person who wants to send you Q21. It is a bit like your bank details.": "Q21 を送ってくれる人に、このアドレスを伝えてください。銀行口座番号のようなものです。", "The one above. Your older addresses stay valid forever: nothing gets lost.": "上に表示されているものです。以前のアドレスもずっと有効なので、何も失われません。", "Tip: create a new address for each person. It is free, and no one can link your payments together.": "ヒント:相手ごとに新しいアドレスを作りましょう。無料で、誰もあなたの支払いを結びつけられなくなります。", "All your addresses come from your backup code: it is enough to get them all back. Your balance is their total. Mining creates one per block found: they are tidied away below.": "すべてのアドレスはバックアップコードから作られます。コードがあれば、すべて取り戻せます。残高はそれらの合計です。マイニングでは見つけたブロックごとに 1 つ作られ、下にまとめてあります。", "Search your addresses": "自分のアドレスを検索", "A typo? The wallet spots it and blocks the payment.": "入力ミスがあれば、ウォレットが見つけて送金を止めます。", "Up to 8 digits after the decimal point.": "小数点以下 8 桁まで入力できます。", "Pay several people in one payment, and pay the fee only once.": "一度の送金で複数の人に支払え、手数料も 1 回分で済みます。", "Network fee (Q21)": "ネットワーク手数料 (Q21)", "Calculated automatically. You can change it.": "自動で計算されます。変更もできます。", "Fee setting (advanced)": "手数料の調整 (上級者向け)", "Leave 2. If the payment is refused for “fee too low”, put 3 or 4, then Recalculate the fee.": "通常は 2 のままにしてください。「手数料が低すぎる」と拒否されたら 3 か 4 にして、「手数料を再計算」を押してください。", "Recalculate the fee": "手数料を再計算", "Read the address carefully: no one will be able to undo a mistake.": "アドレスをよく確認してください。間違いは誰にも取り消せません。", "✓ Payment sent!": "✓ 送金しました!", "It will be confirmed in about 2 minutes, at the next block. You will see it in Activity.": "約 2 分後、次のブロックで確定します。「履歴」に表示されます。", "The fee had to rise slightly: what would come back to you as change is too small to keep. Raise the fee to the amount shown, or change the amount slightly.": "手数料を少し上げる必要があります。おつりが小さすぎて残せないためです。表示された手数料に上げるか、金額を少し変えてください。", "This address belongs to another network: nothing can be sent to it from here.": "このアドレスは別のネットワークのものです。ここからは送金できません。", "Invalid address: a character is probably mistyped.": "無効なアドレスです。おそらく 1 文字が間違っています。", "Your balance is too low for this amount and the fee.": "この金額と手数料に対して残高が足りません。", "A previous payment is not confirmed yet. Wait for the next block (about 2 minutes), then try again.": "前の送金がまだ確定していません。次のブロック (約 2 分) を待ってから、もう一度お試しください。", "This amount needs too many small coins at once. Gather your small coins with the button below, then send again.": "この金額には一度に多くの小さなコインが必要です。下のボタンで小さなコインをまとめてから、もう一度送ってください。", "The minimum amount is 0.0001 Q21.": "最小金額は 0.0001 Q21 です。", "The fee is too low. In “Fee setting (advanced)”, put 3 or 4, then Recalculate the fee.": "手数料が低すぎます。「手数料の調整 (上級者向け)」を 3 か 4 にして、「手数料を再計算」を押してください。", "No one receives it, not even a miner: it leaves the supply for good. The name is then yours for life, tied to this wallet's backup code. No one can take it from you, nor register a name that looks like it.": "誰も受け取りません。マイナーも受け取らず、永久に供給量から消えます。名前はこのウォレットのバックアップコードに結び付けられ、生涯あなたのものになります。誰もそれを奪うことも、似た名前を登録することもできません。", "This wallet has no identity yet: it needs a backup code and the post-quantum signer.": "このウォレットにはまだアイデンティティがありません。バックアップコードと耐量子署名機能が必要です。", "3 to 30 characters: lowercase letters, digits and hyphens. This name is yours forever, tied to your backup code. 3 names at most.": "3〜30 文字:英小文字、数字、ハイフン。この名前はずっとあなたのもので、バックアップコードに結びついています。最大 3 つまで。", "My verified contacts": "確認済みの連絡先", "A wallet connected right now": "いま接続しているウォレット", "This amount is set aside for this channel. You pay this person with it, and what remains comes back to your balance when the channel closes.": "この金額はこのチャネル用に取り分けられます。相手への支払いはここから行い、残りはチャネルを閉じたときに残高へ戻ります。", "Nothing proves who is behind it. Check together first with the words read aloud.": "相手が誰なのかを証明するものはありません。まず、読み上げた言葉で一緒に確認してください。", "I know who it is": "相手が誰か知っています", "“Arriving” is a payment you received: it becomes final in about a second.": "「受取中」は受け取った支払いです。約 1 秒で確定します。", "You set an amount aside for one person. Then you pay each other instantly and almost for free. When it closes, each one gets their share back.": "ある人のために金額を取り分けます。その後は、互いに一瞬で、ほぼ無料で支払えます。閉じるときに、それぞれが自分の分を受け取ります。", "Amount too high: send at most what “You can send” shows.": "金額が多すぎます。「送金できる額」に表示された額までにしてください。", "Only recent movements are shown. Older ones are not lost: they are in your balance.": "最近の履歴だけを表示しています。古いものも失われてはおらず、残高に含まれています。", "Confirmations: the number of blocks added since the payment. From 1, it is confirmed.": "確認数:支払い後に追加されたブロックの数です。1 以上なら確定しています。", "My contacts": "連絡先", "Choose a contact and the address fills in by itself.": "連絡先を選ぶと、アドレスが自動で入力されます。", "Choose a contact…": "連絡先を選ぶ…", "Save the addresses you send to under a name: Mum, Dad, an exchange… Each address is checked before it is saved.": "送金先のアドレスを名前付きで保存できます(お母さん、お父さん、取引所など)。保存の前に、アドレスは必ず確認されます。", "Add a contact": "連絡先を追加", "Contact name": "連絡先の名前", "Address": "アドレス", "What is it for? (optional)": "用途 (任意)", "What is it for?": "用途", "No contact yet. Add the addresses you send to, to find them again in one click.": "まだ連絡先がありません。送金先のアドレスを追加すると、ワンクリックで呼び出せます。", "Give this contact a name.": "この連絡先に名前を付けてください。", "Paste the address of this contact.": "この連絡先のアドレスを貼り付けてください。", "Save this contact?": "この連絡先を保存しますか?", "Check the address character by character: a payment to a wrong address cannot be undone.": "アドレスを 1 文字ずつ確認してください。間違ったアドレスへの送金は取り消せません。", "Save this contact": "この連絡先を保存", "✓ Contact saved": "✓ 連絡先を保存しました", "Contact not saved": "連絡先は保存されませんでした", "Remove this contact? The address itself is not affected.": "この連絡先を削除しますか?アドレス自体には影響しません。", "Yes, remove": "はい、削除します", "✓ Contact removed": "✓ 連絡先を削除しました", "Save this address in My contacts": "このアドレスを連絡先に保存", "This address belongs to another network.": "このアドレスは別のネットワークのものです。", "Your contacts are full: remove one first.": "連絡先がいっぱいです。先に 1 件削除してください。", "This contact no longer exists.": "この連絡先はもうありません。", "Each amount must be at least 0.0001 Q21.": "各金額は 0.0001 Q21 以上にしてください。", "Wallet sections": "ウォレットのセクション", "a name, a number (#12) or part of an address": "名前、番号 (#12)、またはアドレスの一部", "Also show the mining addresses": "マイニング用のアドレスも表示", "the wallet starts.": "ウォレットの起動時に反映されます。", "Show only": "表示する種類", "who or what it is for — visible only to you": "誰に、何のためのものか — あなただけに見えます", "received": "受取", "sent": "送金", "Amounts sent incomplete": "送金額が不完全です", "For at least one payment, the coin spent predates the window examined: its value was not found, so the amount sent cannot be established. These amounts are shown preceded by “≥” — a minimum, not a fact.": "少なくとも 1 件の送金で、使われたコインが調べた範囲より古いため、その金額が見つからず、送金額を確定できません。これらの金額には「≥」が付いています。最小値であり、確定値ではありません。", "Program version": "プログラムのバージョン", "the one you are running — compare it with the version announced in the release": "実行中のバージョンです。リリースで告知されたバージョンと比べてください", "Single-use address": "一度だけ使うアドレス", "Reuse": "再利用", "Scheme": "方式", "Requesting…": "リクエスト中…", "Address not created": "アドレスは作成されませんでした", "Address of another recipient": "別の受取人のアドレス", "not confirmed yet": "まだ確定していません", "Follow this transaction in the explorer": "エクスプローラーでこの取引を確認する", "Reference:": "参照番号:", "Payment rejected": "送金は拒否されました", "Sending…": "送金中…", "Partial history": "一部の履歴", "Your funds are not lost": "資金は失われていません", ": the balance is still correct. Close and reopen the wallet: it will request these blocks from the network again.": "。残高は正しいままです。ウォレットを閉じて開き直すと、これらのブロックをネットワークに再度要求します。", "History unavailable": "履歴を表示できません", "No address derived yet. The button above creates one.": "まだアドレスがありません。上のボタンで作成できます。", "Nothing yet. Your first movements will appear here — receive Q21 from the Receive tab, or find a block from the Mine tab.": "まだ何もありません。最初の入出金はここに表示されます。「受け取る」タブで Q21 を受け取るか、「マイニング」タブでブロックを見つけてください。", "mining rewards: they belong to you, but cannot be used yet": "マイニング報酬:あなたのものですが、まだ使えません", "No block found yet. It is a lottery: the switch above buys attempts, and luck decides when.": "まだブロックは見つかっていません。これは抽選のようなものです。上のスイッチで試行を重ね、いつ当たるかは運次第です。", "Y": "Y", "outgoing": "送金", "incoming": "受取", "Another contact already has this name, or one that looks just like it.": "別の連絡先がすでにこの名前、またはそっくりな名前を使っています。", "Another contact already has this name.": "別の連絡先がすでにこの名前を使っています。", "The other side says this copy is old": "相手は、このコピーが古いと言っています", "It never proved it. If you restored this wallet from a backup, do not close alone: an old copy closed alone can lose the whole channel. If you did not, you can go on.": "相手はそれを証明していません。このウォレットをバックアップから復元した場合は、単独で閉じないでください。古いコピーを単独で閉じると、チャネル全体を失うことがあります。復元していなければ、続けて構いません。", "I did not restore this wallet from a backup": "このウォレットをバックアップから復元していません", "Tick the box first, only if this wallet was not restored from a backup.": "このウォレットをバックアップから復元していない場合のみ、先にチェックを入れてください。", "The other side said this copy is older, without proving it. Close alone only if this wallet was not restored from a backup.": "相手はこのコピーが古いと言いましたが、証明していません。このウォレットをバックアップから復元していない場合のみ、単独で閉じてください。", "This name cannot be used: it looks like another contact's, or imitates letters. Choose another.": "この名前は使えません。別の連絡先の名前に似ているか、文字をまねた記号が含まれています。別の名前にしてください。", "This name is written with characters that imitate letters: write it with ordinary letters.": "この名前には文字をまねた記号が使われています。普通の文字で書いてください。", "⚠ Looks like another contact:": "⚠ 別の連絡先に似ています:", ". Check the address before paying.": "。支払う前にアドレスを確認してください。", "This name looks like another contact's. Check the address character by character.": "この名前は別の連絡先の名前に似ています。アドレスを 1 文字ずつ確認してください。", "This wallet signs with a different signature than the default one, and payment channels need the default one. To open channels, create a new wallet with the default signature.": "このウォレットは既定とは別の署名方式を使っていますが、プライベートチャネルには既定の署名方式が必要です。チャネルを開くには、既定の署名方式で新しいウォレットを作成してください。", "This wallet signs with a different signature than the default one: a closing agreed with the other side would pay it an address it cannot spend. Close the channel alone: your share comes back to your identity address, where a button brings it back to your balance.": "このウォレットは既定とは別の署名方式を使っています。相手と合意して閉じると、このウォレットが使えないアドレスに支払われてしまいます。チャネルは単独で閉じてください。あなたの取り分はアイデンティティアドレスに戻り、ボタンひとつで残高に戻せます。", "Close this channel alone": "このチャネルを単独で閉じる", "The channel closes from this wallet, without the other side. Your share comes back after the delay agreed at the opening.": "チャネルは相手なしで、このウォレットから閉じられます。あなたの取り分は、開設時に合意した期間の後に戻ります。", "You can now open a channel with this contact, or verify it.": "この連絡先とチャネルを開いたり、確認したりできるようになりました。", "Through Tor, this takes up to a minute.": "Tor 経由のため、最大で1分ほどかかります。", "The computers you are connected to are asked where it is.": "接続中のコンピューターに、この連絡先の居場所を問い合わせています。", "Opening in progress": "開設中", "Waiting for a block to include the funding.": "資金のトランザクションがブロックに入るのを待っています。", "The channel opens once the last block is in: payments can start then.": "最後のブロックが入るとチャネルが開き、支払いを始められます。", "Trying to reach this contact…": "この連絡先への接続を試みています…", "Their computer may have just woken up or been updated: this can take a few minutes. The wallet tries again by itself.": "相手のコンピューターはスリープから復帰したばかりか、更新されたばかりかもしれません。数分かかることがあります。ウォレットが自動で再試行します。", "This contact cannot receive calls yet": "この連絡先はまだ着信を受けられません", "But they can call you: ask them to press Connect on their side. Meanwhile, the wallet keeps looking for them.": "ただし、相手からあなたに接続できます。相手側で「接続」を押してもらってください。その間もウォレットは相手を探し続けます。", "This contact cannot be reached for now": "この連絡先には今は接続できません", "Their wallet is probably closed, or their computer asleep. Nothing is lost: press Connect again later, or ask them to call you.": "相手のウォレットが閉じているか、コンピューターがスリープ中のようです。何も失われていません。後でもう一度「接続」を押すか、相手から接続してもらってください。", "But they can call you: ask them to press Connect on their side.": "ただし、相手からあなたに接続できます。相手側で「接続」を押してもらってください。", "Tor is preparing your address: your contacts can call you in a few minutes.": "Tor があなたのアドレスを準備しています。数分後には連絡先から接続できるようになります。", "Your contacts can call you: your address answers.": "連絡先からあなたに接続できます。あなたのアドレスは応答しています。", "Your address does not answer right now. The wallet starts Tor again by itself: nothing to do for now.": "あなたのアドレスは今は応答していません。ウォレットが自動で Tor を再起動します。今は何もする必要はありません。", "Your address is being set up on the network, a few minutes after the wallet opens or the computer wakes: your contacts can call you in a moment.": "ウォレットを開いた後やコンピューターの復帰後、数分であなたのアドレスがネットワーク上に用意されます。まもなく連絡先から接続できるようになります。", "Your contacts cannot call this wallet for now: on the Network page, turn on “Become a node” (with Tor, your address stays hidden). You can still call them.": "今は連絡先からこのウォレットに接続できません。ネットワークのページで「ノードになる」をオンにしてください(Tor を使えばアドレスは隠れたままです)。あなたから相手に接続することはできます。", "It was probably restored from a backup, and can no longer pay or close safely. If you did not restore this wallet from a backup either, close the channel now: the other side gets its share back, and yours comes back after the delay.": "おそらくバックアップから復元されたもので、安全に支払いや閉鎖ができません。このウォレットもバックアップから復元していなければ、今すぐチャネルを閉じてください。相手は自分の取り分を受け取り、あなたの取り分は待機期間の後に戻ります。", "The other side seems to run an older copy": "相手は古いコピーを使っているようです", "Close alone only if this wallet was not restored from a backup: if it was, its latest state is an old one, and closing alone could lose the whole channel.": "このウォレットをバックアップから復元していない場合にのみ、単独で閉じてください。復元した場合、その最新の状態は古いもので、単独で閉じるとチャネル全体を失うことがあります。", "The other side seems to run an older copy of the channel. Close alone only if this wallet was not restored from a backup.": "相手はチャネルの古いコピーを使っているようです。このウォレットをバックアップから復元していない場合にのみ、単独で閉じてください。", "The words changed on the screen: read the new words aloud together, then answer again.": "画面の単語が変わりました。新しい単語を一緒に声に出して読んでから、もう一度答えてください。", "The wallet has stopped": "ウォレットは停止しています", "This page no longer shows anything. Start Q21 Wallet again: it opens a new page. You can close this one.": "このページにはもう何も表示されません。Q21 Wallet をもう一度起動すると、新しいページが開きます。このページは閉じてかまいません。", "The chain was reorganized and this channel's funding must confirm again. Nothing is lost: payments resume by themselves once it does, usually within a few blocks.": "チェーンが再編成されたため、このチャネルの資金をもう一度確認する必要があります。何も失われていません。確認されれば、通常は数ブロックで支払いが自動的に再開します。", "You already have many recent channels with this contact. Closed channels stay watched for about a day for your safety; you can open a new one tomorrow.": "この連絡先とは最近のチャネルがすでに多数あります。閉じたチャネルは安全のため約1日監視されます。明日には新しいチャネルを開けます。", "the wallet has stopped": "ウォレットは停止しました", "the wallet does not answer": "ウォレットが応答しません", "The last addition to this channel is still being secured: you can add again in about a day. Payments go on meanwhile.": "このチャネルへの直前の追加はまだ確定処理中です。約 1 日後に再び追加できます。その間も支払いは続けられます。", "The last 10 blocks came about every minute": "直近 10 ブロックは約 1 分ごとに届きました", "The last 10 blocks came about every 2 minutes": "直近 10 ブロックは約 2 分ごとに届きました", "This addition can no longer happen: a coin it was to add was spent elsewhere. Close the channel without the other side: your share comes back after the channel's delay.": "この追加はもう行えません。追加するはずだったコインが別の場所で使われました。相手なしでチャネルを閉じてください。あなたの取り分はチャネルの待機期間の後に戻ります。", "This addition can no longer happen": "この追加はもう行えません", "A coin it was to add has been spent elsewhere, so it will never be in a block. Payments in this channel cannot resume: close it without the other side, below. Your share comes back to your balance after the channel's delay.": "追加するはずだったコインが別の場所で使われたため、この追加がブロックに入ることはありません。このチャネルでの支払いは再開できません。下のボタンから相手なしで閉じてください。あなたの取り分はチャネルの待機期間の後に残高へ戻ります。", "given up": "放棄", "nothing": "なし", "its name now belongs to someone else": "その名前は現在別の人のものです", "Once the closing fee is paid, your share of this channel would be too small for the chain to keep, and would be lost. Let the other side close it.": "閉鎖手数料を払うと、このチャネルのあなたの取り分はチェーンが保持できないほど小さくなり、失われます。相手側に閉じてもらってください。", "Fee to bring your share to your wallet": "取り分をウォレットへ戻す手数料", "Most it could be, if a tiny leftover can't be returned": "返せないほど小さいおつりが出る場合の上限", "Check that the code written on your sheet is right, without changing anything in your wallet.": "用紙に書いたコードが正しいか確認します。ウォレットは何も変わりません。", "Type it from your sheet: pasting is not accepted here. Only its beginning and its last four characters stay visible.": "用紙を見ながら入力してください。ここでは貼り付けできません。表示されるのは最初の部分と最後の4文字だけです。", "This code is not right.": "このコードは正しくありません。", "Type the code from your sheet: pasting is not accepted here.": "用紙を見ながらコードを入力してください。ここでは貼り付けできません。", "Erased after two minutes without typing.": "2分間入力がなかったため消去しました。", "Too many attempts. Wait a minute.": "試行回数が多すぎます。1分待ってください。", "No peer connected: an entry point refused this connection because too many nodes from your network are already connected to it (at most 4 per home connection).": "接続中のピアがありません。あなたのネットワークからすでに多くのノードが接続しているため、エントリーポイントがこの接続を拒否しました(1 つの回線につき最大 4 台)。", "Starting…": "起動中…", "Speed": "速さ", "Economy: may wait several blocks": "エコノミー: 数ブロック待つことがあります", "Normal": "通常", "Fast: next block, pays more": "高速: 次のブロック、手数料は高め", "The fee follows the speed. When the network is busy, Fast pays more to go first.": "手数料は速さに応じて決まります。ネットワークが混んでいるとき、「高速」は多めに払って先に通ります。", "Accelerate": "加速する", "Accelerate this payment": "この支払いを加速する", "A new transaction from your wallet to itself spends the change of this payment and pays for both: miners take them together, in one of the next blocks.": "あなたのウォレットから自分自身への新しい取引が、この支払いのおつりを使って両方の手数料を払います。マイナーは両方を一緒に、次のいずれかのブロックに入れます。", "Extra fee": "追加の手数料", "Accelerating…": "加速中…", "✓ Payment accelerated": "✓ 支払いを加速しました", "Both should be confirmed in one of the next blocks.": "両方とも次のいずれかのブロックで承認されるはずです。", "This payment could not be accelerated": "この支払いは加速できませんでした", "The network is full: getting in now costs more than the wallet pays on its own. Wait a few blocks, or type a fee yourself.": "ネットワークが満杯です。いま入るには、ウォレットが自動で払う額より多くかかります。数ブロック待つか、手数料を自分で入力してください。", "Your share of this channel is too small to pay the closing fee. Let the other side close it, or close it without the other side.": "このチャネルのあなたの取り分では閉鎖手数料を払えません。相手側に閉じてもらうか、相手なしで閉じてください。", "The network is full": "ネットワークが満杯です", "Yes, I accept": "はい、承諾します", "No, I cancel": "いいえ、取り消します", "Your payment is kept waiting; it will leave as soon as possible. Leave the wallet open.": "支払いを送信待ちにしました。送れるようになりしだい送られます。ウォレットは開いたままにしてください。", "Cancel this payment": "この支払いを取り消す", "Payment canceled. Nothing was sent or debited.": "支払いを取り消しました。何も送られず、引き落とされてもいません。", "Your payment could not leave in 24 hours. Nothing was sent or debited.": "24 時間以内に支払いを送れませんでした。何も送られず、引き落とされてもいません。", "Waiting to leave": "送信待ち", "Maximum fee (Q21)": "最大手数料 (Q21)", "Maximum fee": "最大手数料", "including": "うち", "Q21 waiting to leave": "Q21 が送信待ち", "Leaving now": "送信中", "It is leaving right now and can no longer be canceled.": "いま送信中のため、もう取り消せません。", "Your payment has left.": "支払いは送信されました。", "The maximum fee cannot be lower than the one proposed.": "最大手数料は、提案された額より低くできません。", "The wallet did not answer. You can press “Yes, I accept” again: the payment is never kept twice.": "ウォレットから応答がありません。「はい、承諾します」をもう一度押しても大丈夫です。支払いが二重に送信待ちになることはありません。", "Look at “Waiting to leave”: if the payment is there, you can cancel it.": "「送信待ち」を確認してください。支払いがあれば、そこで取り消せます。", "The list of payments kept waiting could not be read: none of them will leave. Look at your history before sending again.": "送信待ちの支払いの一覧を読み取れませんでした。その中の支払いは送られません。もう一度送る前に、履歴を確認してください。"}};
const I18N_PATTERNS = {
  "fr": [
    [/^Your payment of ([\d.,]+) Q21 to (.+) cannot leave right away\. Do you want to keep it waiting, for 24 hours at most\? It will leave on its own as soon as possible, with at most ([\d.,]+) Q21 in fees\.$/, "Votre paiement de $1 Q21 à $2 ne peut pas partir tout de suite. Voulez-vous le garder en attente, pendant 24 heures au plus\u00a0? Il partira tout seul dès que possible, avec $3 Q21 de frais au maximum."],
    [/^(\d+) h (\d+) min left$/, "encore $1 h $2 min"],
    [/^(\d+) min left$/, "encore $1 min"],
    [/^The network is full: getting in now costs more than the wallet pays on its own\. Wait a few blocks, or type a fee yourself\. Fee needed now: (.+) Q21\.$/, "Le réseau est plein : y entrer maintenant coûte plus que ce que le portefeuille paie de lui-même. Attendez quelques blocs, ou tapez vous-même des frais. Frais nécessaires maintenant : $1 Q21."],
    [/^Your share comes back in (.+) blocks, about (.+) days\. Nothing to do\.$/, "Votre part revient dans $1 blocs, soit environ $2 jours. Rien à faire."],
    [/^Your share comes back in (.+) blocks, about (.+)\. Nothing to do\.$/, "Votre part revient dans $1 blocs, soit environ $2. Rien à faire."],
    [/^Back in (.+) blocks, about (.+) days$/, "Retour dans $1 blocs, soit environ $2 jours"],
    [/^Back in (.+) blocks, about (.+)$/, "Retour dans $1 blocs, soit environ $2"],
    [/^Once both sides are online, close it together: your share comes back after one confirmation, about (.+)\.$/, "Quand vous serez connectés tous les deux, fermez-le ensemble : votre part revient après une confirmation, soit environ $1."],
    [/^Your share comes back only after the channel's safety delay: (.+) blocks, about (.+) days\.$/, "Votre part ne revient qu'après le délai de sécurité du canal : $1 blocs, soit environ $2 jours."],
    [/^Your share comes back only after the channel's safety delay: (.+) blocks, about (.+)\.$/, "Votre part ne revient qu'après le délai de sécurité du canal : $1 blocs, soit environ $2."],
    [/^Next try in (.+) s\.$/, "Prochain essai dans $1 s."],
    [/^You can add up to (.+) Q21\.$/, "Vous pouvez ajouter jusqu'à $1 Q21."],
    [/^Names open at block (.+)\.$/, "Les noms ouvrent au bloc $1."],
    [/^Channels activate at block (.+)\.$/, "Les canaux s'activent au bloc $1."],
    [/^(.+) block\(s\) remain, about (.+) days\.$/, "Il reste $1 bloc(s), soit environ $2 jours."],
    [/^(.+) block\(s\) remain, about (.+)\.$/, "Il reste $1 bloc(s), soit environ $2."],
    [/^If the peer disappears, your funds stay recoverable: closing without it returns them after a delay of (.+) blocks, about (.+) days\.$/, "Si le pair disparaît, vos fonds restent récupérables : une fermeture sans lui vous les rend après un délai de $1 blocs, soit environ $2 jours."],
    [/^If the peer disappears, your funds stay recoverable: closing without it returns them after a delay of (.+) blocks, about (.+)\.$/, "Si le pair disparaît, vos fonds restent récupérables : une fermeture sans lui vous les rend après un délai de $1 blocs, soit environ $2."],
    [/^The other side is setting up the channel\. Its funding transaction then waits for (.+) confirmation\(s\), about (.+) days: this panel shows the channel open once they are in\.$/, "L'autre côté met le canal en place. Sa transaction d'ouverture attend ensuite $1 confirmation(s), soit environ $2 jours : ce panneau montre le canal ouvert dès qu'elles sont là."],
    [/^The other side is setting up the channel\. Its funding transaction then waits for (.+) confirmation\(s\), about (.+): this panel shows the channel open once they are in\.$/, "L'autre côté met le canal en place. Sa transaction d'ouverture attend ensuite $1 confirmation(s), soit environ $2 : ce panneau montre le canal ouvert dès qu'elles sont là."],
    [/^Gap seen: about (.+) days\.$/, "Écart constaté : environ $1 jours."],
    [/^Gap seen: about (.+)\.$/, "Écart constaté : environ $1."],
    [/^What is yours, (.+) Q21, comes back to your balance once the closing is confirmed\.$/, "Ce qui est à vous, $1 Q21, revient dans votre solde une fois la fermeture confirmée."],
    [/^Open this wallet at least once every (.+) days while the channel is open: it checks that the other side plays fair\.$/, "Ouvrez ce portefeuille au moins une fois tous les $1 jours tant que le canal est ouvert : il vérifie que l'autre côté joue franc jeu."],
    [/^Open this wallet at least once every (.+) while the channel is open: it checks that the other side plays fair\.$/, "Ouvrez ce portefeuille au moins une fois toutes les $1 tant que le canal est ouvert : il vérifie que l'autre côté joue franc jeu."],
    [/^My names · (.+) of (.+)$/, "Mes noms · $1 sur $2"],
    [/^next release: (.+) Q21 in (.+) block\(s\), about (.+) days — at block (.+)$/, "prochaine libération : $1 Q21 dans $2 bloc(s), soit environ $3 jours — au bloc $4"],
    [/^next release: (.+) Q21 in (.+) block\(s\), about (.+) — at block (.+)$/, "prochaine libération : $1 Q21 dans $2 bloc(s), soit environ $3 — au bloc $4"],
    [/^(.+) block\(s\), about (.+) days$/, "$1 bloc(s), soit environ $2 jours"],
    [/^(.+) block\(s\), about (.+)$/, "$1 bloc(s), soit environ $2"],
    [/^You can lock up to (.+) Q21: your available balance, less the funding fee of (.+) Q21\.$/, "Vous pouvez bloquer jusqu'à $1 Q21 : votre solde disponible, moins les frais d'ouverture de $2 Q21."],
    [/^The smallest channel holds (.+) Q21\.$/, "Le plus petit canal contient $1 Q21."],
    [/^The capacity must be at least (.+) Q21\.$/, "La capacité doit être d'au moins $1 Q21."],
    [/^The capacity can be at most (.+) Q21\.$/, "La capacité ne peut pas dépasser $1 Q21."],
    [/^Not enough funds: (.+) Q21 needed with the fee, (.+) Q21 spendable\.$/, "Fonds insuffisants : $1 Q21 nécessaires avec les frais, $2 Q21 dépensables."],
    [/^You can send up to (.+) Q21 in this channel, at once and with no fee\.$/, "Vous pouvez envoyer jusqu'à $1 Q21 dans ce canal, aussitôt et sans frais."],
    [/^Not enough in this channel: (.+) Q21 requested, (.+) Q21 available\.$/, "Pas assez dans ce canal : $1 Q21 demandés, $2 Q21 disponibles."],
    [/^The closing fee, (.+) Q21, is taken from your balance in the channel\.$/, "Les frais de fermeture, $1 Q21, sont pris sur votre solde dans le canal."],
    [/^✓ (.+) coins gathered into one$/, "✓ $1 pièces regroupées en une seule"],
    [/^Fee: (.+) Q21\.$/, "Frais : $1 Q21."],
    [/^(.+) address\(es\) in total$/, "$1 adresse(s) au total"],
    [/^(.+) requested address\(es\) · (.+) from mining, tucked away$/, "$1 adresse(s) demandée(s) · $2 de minage rangée(s)"],
    [/^(.+) requested address\(es\)$/, "$1 adresse(s) demandée(s)"],
    [/^(.+) address\(es\) in total, (.+) of them from mining$/, "$1 adresse(s) au total, dont $2 de minage"],
    [/^Also show the (.+) mining address\(es\)$/, "Afficher aussi les $1 adresse(s) de minage"],
    [/^No requested address yet\. The “New address” button creates one, which you can name\. Your (.+) mining address\(es\) are tucked away: they received your rewards and count in your balance\.$/, "Aucune adresse demandée pour l'instant. Le bouton « Nouvelle adresse » en crée une, que vous pourrez nommer. Vos $1 adresse(s) de minage sont rangées\u00a0: elles ont reçu vos récompenses et comptent dans votre solde."],
    [/^(.+) earlier block\(s\) found — all counted in the total earned\.$/, "$1 trouvaille(s) plus ancienne(s) — toutes comptées dans le total gagné."],
    [/^(.+) address\(es\) found out of (.+)$/, "$1 adresse(s) trouvée(s) sur $2"],
    [/^Block (.+)$/, "Bloc $1"],
    [/^Measured over (.+) block\(s\), or (.+) day\(s\) of chain time\. This figure is not declared by anyone: it is derived from the work actually spent to produce them\.$/, "Mesuré sur $1 bloc(s), soit $2 jour(s) de chaîne. Ce chiffre ne se déclare pas : il se déduit du travail réellement dépensé pour les produire."],
    [/^Measured over (.+) block\(s\), or (.+) minute\(s\) of chain time\. This figure is not declared by anyone: it is derived from the work actually spent to produce them\.$/, "Mesuré sur $1 bloc(s), soit $2 minute(s) de chaîne. Ce chiffre ne se déclare pas : il se déduit du travail réellement dépensé pour les produire."],
    [/^Measured over (.+) block\(s\), or (.+) second\(s\) of chain time\. This figure is not declared by anyone: it is derived from the work actually spent to produce them\.$/, "Mesuré sur $1 bloc(s), soit $2 seconde(s) de chaîne. Ce chiffre ne se déclare pas : il se déduit du travail réellement dépensé pour les produire."],
    [/^Measured over (.+) block\(s\), or (.+) hour\(s\) of chain time\. This figure is not declared by anyone: it is derived from the work actually spent to produce them\.$/, "Mesuré sur $1 bloc(s), soit $2 heure(s) de chaîne. Ce chiffre ne se déclare pas : il se déduit du travail réellement dépensé pour les produire."],
    [/^available in about (.+) days$/, "disponible dans environ $1 jours"],
    [/^available in about (.+)$/, "disponible dans environ $1"],
    [/^about (.+)% of the network's measured power$/, "soit environ $1 % de la puissance mesurée du réseau"],
    [/^(.+) min ago$/, "il y a $1 min"],
    [/^Searched from block (.+) to (.+)\.$/, "Recherche du bloc $1 au bloc $2."],
    [/^Connected to (.+) nodes through Tor$/, "Connecté à $1 nœuds via Tor"],
    [/^(.+) h ago$/, "il y a $1 h"],
    [/^(.+) day\(s\) ago$/, "il y a $1 jour(s)"],
    [/^The last 10 blocks came about every (.+) minutes$/, "Les 10 derniers blocs sont arrivés environ toutes les $1 minutes"],
    [/^your machine recomputed every one of them itself — (.+) transaction\(s\) waiting to be included$/, "votre machine les a tous recalculés elle-même — $1 transaction(s) en attente d'être inscrite(s)"],
    [/^(.+) computer\(s\) connected\. What is shown below only counts blocks already verified by this machine\.$/, "$1 ordinateur(s) relié(s). Ce qui est affiché ci-dessous ne compte que les blocs déjà vérifiés par cette machine."],
    [/^(.+) attempts\/s$/, "$1 tentatives/s"],
    [/^· (.+) computer\(s\) · block (.+)$/, "· $1 ordinateur(s) · bloc $2"],
    [/^(.+) GiB$/, "$1 Gio"],
    [/^· (.+) block\(s\) left$/, "· $1 bloc(s) restants"],
    [/^(.+) of (.+) blocks$/, "$1 sur $2 blocs"],
    [/^([\d.]+) blocks\/s · about (.+)$/, "$1 blocs/s · environ $2"],
    [/^([\d.]+) blocks\/s · time left unknown$/, "$1 blocs/s · durée inconnue"],
    [/^([\d.]+) blocks\/s$/, "$1 blocs/s"],
    [/^Your machine has verified (.+) block\(s\), but with no one to talk to it cannot know whether there are more\. The displayed balance may therefore be incomplete\.$/, "Votre machine a vérifié $1 bloc(s), mais sans personne à qui parler elle ne peut pas savoir s'il en existe d'autres. Le solde affiché est donc peut-être incomplet."],
    [/^Insufficient funds: (.+) Q21 requested, (.+) Q21 spendable\.$/, "Fonds insuffisants : $1 Q21 demandés, $2 Q21 dépensables."],
    [/^(.+) — this address can only be spent by a signature of this scheme\.$/, "$1 — cette adresse ne peut être dépensée que par une signature de ce schéma."],
    [/^No address matches “(.*)”\. All (.+) of your addresses remain valid\.$/, "Aucune adresse ne correspond à « $1 ». Vos $2 adresses restent toutes valides."],
    [/^— (.+) bytes\.$/, "— $1 octets."],
    [/^(.+) unreadable block\(s\) — history incomplete$/, "$1 bloc(s) illisible(s) — historique incomplet"],
    [/^usable at block (.+)$/, "utilisable au bloc $1"],
    [/^(.*) What would come back as change is too small to keep, and would go to the fee on top of the one you confirmed\. Raise the fee to the amount shown, or change the amount slightly\.$/, "$1 Ce qui reviendrait en monnaie est trop petit pour être gardé, et irait aux frais en plus de ceux que vous avez confirmés. Montez les frais au montant indiqué, ou modifiez légèrement le montant."],
    [/^(.+) MiB$/, "$1 Mio"],
    [/^(.+) KiB$/, "$1 Kio"],
    [/^(\d+) B$/, "$1 o"],
    [/^the name (.+) was registered (\d+) block\(s\) ago: it can be added as a contact once (\d+) blocks deep, in a few minutes$/, "le nom $1 a été enregistré il y a $2 bloc(s)\u00a0: il pourra être ajouté comme contact à $3 blocs de profondeur, dans quelques minutes"],
    [/^Starting: checking the last blocks \((.+) of (.+)\)…$/, "Démarrage : vérification des derniers blocs ($1 sur $2)…"],
    [/^Starting: restoring pending transactions \((.+) of (.+)\)…$/, "Démarrage : reprise des transactions en attente ($1 sur $2)…"],
  ],
  "ja": [
    [/^Your payment of ([\d.,]+) Q21 to (.+) cannot leave right away\. Do you want to keep it waiting, for 24 hours at most\? It will leave on its own as soon as possible, with at most ([\d.,]+) Q21 in fees\.$/, "$2 宛ての $1 Q21 の支払いは、すぐには送れません。最長 24 時間、送信待ちにしておきますか? 送れるようになりしだい自動で送られます。手数料は最大 $3 Q21 です。"],
    [/^(\d+) h (\d+) min left$/, "残り $1 時間 $2 分"],
    [/^(\d+) min left$/, "残り $1 分"],
    [/^The network is full: getting in now costs more than the wallet pays on its own\. Wait a few blocks, or type a fee yourself\. Fee needed now: (.+) Q21\.$/, "ネットワークが満杯です。いま入るには、ウォレットが自動で払う額より多くかかります。数ブロック待つか、手数料を自分で入力してください。いま必要な手数料: $1 Q21。"],
    [/^Your share comes back in (.+) blocks, about (.+) days\. Nothing to do\.$/, "あなたの分は $1 ブロック後 (約 $2 日) に戻ります。操作は不要です。"],
    [/^Your share comes back in (.+) blocks, about (.+)\. Nothing to do\.$/, "あなたの分は $1 ブロック後 (約 $2) に戻ります。操作は不要です。"],
    [/^Back in (.+) blocks, about (.+) days$/, "$1 ブロック後 (約 $2 日) に戻ります"],
    [/^Back in (.+) blocks, about (.+)$/, "$1 ブロック後 (約 $2) に戻ります"],
    [/^Once both sides are online, close it together: your share comes back after one confirmation, about (.+)\.$/, "双方がオンラインになったら、一緒に閉じます。あなたの分は1回の承認の後、約 $1 で戻ります。"],
    [/^Your share comes back only after the channel's safety delay: (.+) blocks, about (.+) days\.$/, "あなたの分は、チャネルの安全のための待機期間 ($1 ブロック、約 $2 日) の後にしか戻りません。"],
    [/^Your share comes back only after the channel's safety delay: (.+) blocks, about (.+)\.$/, "あなたの分は、チャネルの安全のための待機期間 ($1 ブロック、約 $2) の後にしか戻りません。"],
    [/^Next try in (.+) s\.$/, "次の試行まで $1 秒。"],
    [/^Measured over (.+) block\(s\), or (.+) minute\(s\) of chain time\. This figure is not declared by anyone: it is derived from the work actually spent to produce them\.$/, "$1 ブロック、チェーン上の時間で $2 分にわたって測定しました。この数値は誰かが申告したものではなく、ブロックを作るために実際に費やされた計算量から求めたものです。"],
    [/^Measured over (.+) block\(s\), or (.+) second\(s\) of chain time\. This figure is not declared by anyone: it is derived from the work actually spent to produce them\.$/, "$1 ブロック、チェーン上の時間で $2 秒にわたって測定しました。この数値は誰かが申告したものではなく、ブロックを作るために実際に費やされた計算量から求めたものです。"],
    [/^(.+) computer\(s\) connected\. What is shown below only counts blocks already verified by this machine\.$/, "$1 台のコンピューターに接続中。下の表示は、このマシンが検証済みのブロックだけを数えています。"],
    [/^· (.+) block\(s\) left$/, "· 残り $1 ブロック"],
    [/^([\d.]+) blocks\/s · about (.+)$/, "$1 ブロック/秒 · 約 $2"],
    [/^([\d.]+) blocks\/s · time left unknown$/, "$1 ブロック/秒 · 残り時間は不明"],
    [/^([\d.]+) blocks\/s$/, "$1 ブロック/秒"],
    [/^Your machine has verified (.+) block\(s\), but with no one to talk to it cannot know whether there are more\. The displayed balance may therefore be incomplete\.$/, "このマシンは $1 ブロックを検証しましたが、通信相手がいないため、さらにブロックがあるかどうか分かりません。表示されている残高は不完全な可能性があります。"],
    [/^Insufficient funds: (.+) Q21 requested, (.+) Q21 spendable\.$/, "残高が足りません:$1 Q21 が必要ですが、使えるのは $2 Q21 です。"],
    [/^(.+) — this address can only be spent by a signature of this scheme\.$/, "$1 — このアドレスは、この方式の署名でしか使えません。"],
    [/^No address matches “(.*)”\. All (.+) of your addresses remain valid\.$/, "「$1」に一致するアドレスはありません。$2 個のアドレスはすべて有効なままです。"],
    [/^— (.+) bytes\.$/, "— $1 バイト。"],
    [/^(.+) unreadable block\(s\) — history incomplete$/, "読み取れないブロックが $1 個 — 履歴は不完全です"],
    [/^usable at block (.+)$/, "ブロック $1 から利用可能"],
    [/^You can add up to (.+) Q21\.$/, "最大$1 Q21まで追加できます。"],
    [/^(.*) What would come back as change is too small to keep, and would go to the fee on top of the one you confirmed\. Raise the fee to the amount shown, or change the amount slightly\.$/, "$1 おつりとして戻る額が小さすぎて残せず、確定した手数料に上乗せされてしまいます。手数料を表示の額まで上げるか、金額を少し変えてください。"],
    [/^Names open at block (.+)\.$/, "名前はブロック $1 で利用可能になります。"],
    [/^Channels activate at block (.+)\.$/, "チャネルはブロック $1 で有効になります。"],
    [/^(.+) block\(s\) remain, about (.+) days\.$/, "残り $1 ブロック、約 $2 日です。"],
    [/^(.+) block\(s\) remain, about (.+)\.$/, "残り $1 ブロック、約 $2 です。"],
    [/^If the peer disappears, your funds stay recoverable: closing without it returns them after a delay of (.+) blocks, about (.+) days\.$/, "相手がいなくなっても、資金は取り戻せます。相手なしで閉じると、$1 ブロック (約 $2 日) の待機期間の後に戻ります。"],
    [/^If the peer disappears, your funds stay recoverable: closing without it returns them after a delay of (.+) blocks, about (.+)\.$/, "相手がいなくなっても、資金は取り戻せます。相手なしで閉じると、$1 ブロック (約 $2) の待機期間の後に戻ります。"],
    [/^The other side is setting up the channel\. Its funding transaction then waits for (.+) confirmation\(s\), about (.+) days: this panel shows the channel open once they are in\.$/, "相手がチャネルを準備しています。その後、開設の取引が $1 回の承認 (約 $2 日) を待ちます。承認がそろうと、このパネルでチャネルが開通になります。"],
    [/^The other side is setting up the channel\. Its funding transaction then waits for (.+) confirmation\(s\), about (.+): this panel shows the channel open once they are in\.$/, "相手がチャネルを準備しています。その後、開設の取引が $1 回の承認 (約 $2) を待ちます。承認がそろうと、このパネルでチャネルが開通になります。"],
    [/^Gap seen: about (.+) days\.$/, "ずれ: 約 $1 日"],
    [/^Gap seen: about (.+)\.$/, "ずれ: 約 $1"],
    [/^What is yours, (.+) Q21, comes back to your balance once the closing is confirmed\.$/, "あなたの取り分 $1 Q21 は、閉鎖が承認されると残高に戻ります。"],
    [/^Open this wallet at least once every (.+) days while the channel is open: it checks that the other side plays fair\.$/, "チャネルが開いている間は、少なくとも $1 日に1回このウォレットを開いてください。相手が不正をしていないか確認します。"],
    [/^Open this wallet at least once every (.+) while the channel is open: it checks that the other side plays fair\.$/, "チャネルが開いている間は、少なくとも $1 に1回このウォレットを開いてください。相手が不正をしていないか確認します。"],
    [/^My names · (.+) of (.+)$/, "私の名前 · $1 / $2"],
    [/^next release: (.+) Q21 in (.+) block\(s\), about (.+) days — at block (.+)$/, "次の解放: $2 ブロック後 (約 $3 日) に $1 Q21 — ブロック $4"],
    [/^next release: (.+) Q21 in (.+) block\(s\), about (.+) — at block (.+)$/, "次の解放: $2 ブロック後 (約 $3) に $1 Q21 — ブロック $4"],
    [/^(.+) block\(s\), about (.+) days$/, "$1 ブロック、約 $2 日"],
    [/^(.+) block\(s\), about (.+)$/, "$1 ブロック、約 $2"],
    [/^You can lock up to (.+) Q21: your available balance, less the funding fee of (.+) Q21\.$/, "最大 $1 Q21 まで預けられます。利用可能残高から、開設手数料 $2 Q21 を引いた額です。"],
    [/^The smallest channel holds (.+) Q21\.$/, "最小のチャネルの容量は $1 Q21 です。"],
    [/^The capacity must be at least (.+) Q21\.$/, "容量は $1 Q21 以上である必要があります。"],
    [/^The capacity can be at most (.+) Q21\.$/, "容量は最大 $1 Q21 までです。"],
    [/^Not enough funds: (.+) Q21 needed with the fee, (.+) Q21 spendable\.$/, "残高不足: 手数料込みで $1 Q21 が必要ですが、使えるのは $2 Q21 です。"],
    [/^You can send up to (.+) Q21 in this channel, at once and with no fee\.$/, "このチャネルでは最大 $1 Q21 を、即座に手数料なしで送れます。"],
    [/^Not enough in this channel: (.+) Q21 requested, (.+) Q21 available\.$/, "このチャネルの残高不足: $1 Q21 を指定しましたが、使えるのは $2 Q21 です。"],
    [/^The closing fee, (.+) Q21, is taken from your balance in the channel\.$/, "閉鎖手数料 $1 Q21 は、チャネル内のあなたの残高から差し引かれます。"],
    [/^✓ (.+) coins gathered into one$/, "✓ $1 枚のコインを1枚にまとめました"],
    [/^Fee: (.+) Q21\.$/, "手数料: $1 Q21"],
    [/^(.+) address\(es\) in total$/, "合計 $1 件のアドレス"],
    [/^(.+) requested address\(es\) · (.+) from mining, tucked away$/, "要求したアドレス $1 件 · マイニング用 $2 件は畳まれています"],
    [/^(.+) requested address\(es\)$/, "要求したアドレス $1 件"],
    [/^(.+) address\(es\) in total, (.+) of them from mining$/, "合計 $1 件のアドレス (うちマイニング用 $2 件)"],
    [/^Also show the (.+) mining address\(es\)$/, "マイニング用アドレス $1 件も表示する"],
    [/^No requested address yet\. The “New address” button creates one, which you can name\. Your (.+) mining address\(es\) are tucked away: they received your rewards and count in your balance\.$/, "要求したアドレスはまだありません。「新しいアドレス」ボタンで作成し、名前を付けられます。マイニング用アドレス $1 件は畳まれています。報酬を受け取っており、残高に含まれます。"],
    [/^(.+) earlier block\(s\) found — all counted in the total earned\.$/, "$1 件の古い発見 — すべて獲得合計に含まれます。"],
    [/^(.+) address\(es\) found out of (.+)$/, "$2 件中 $1 件のアドレスが該当"],
    [/^Block (.+)$/, "ブロック $1"],
    [/^Measured over (.+) block\(s\), or (.+) day\(s\) of chain time\. This figure is not declared by anyone: it is derived from the work actually spent to produce them\.$/, "$1 ブロック (チェーン $2 日分) で測定。この数値は申告されるものではなく、それらを生み出すために実際に費やされた仕事量から導かれます。"],
    [/^Measured over (.+) block\(s\), or (.+) hour\(s\) of chain time\. This figure is not declared by anyone: it is derived from the work actually spent to produce them\.$/, "$1 ブロック (チェーン $2 時間分) で測定。この数値は申告されるものではなく、それらを生み出すために実際に費やされた仕事量から導かれます。"],
    [/^available in about (.+) days$/, "約 $1 日で利用可能"],
    [/^available in about (.+)$/, "約 $1 で利用可能"],
    [/^about (.+)% of the network's measured power$/, "ネットワークの測定パワーの約 $1 %"],
    [/^(.+) min ago$/, "$1 分前"],
    [/^Searched from block (.+) to (.+)\.$/, "ブロック $1 から $2 まで検索しました。"],
    [/^Connected to (.+) nodes through Tor$/, "Tor 経由で $1 つのノードに接続中"],
    [/^(.+) h ago$/, "$1 時間前"],
    [/^(.+) day\(s\) ago$/, "$1 日前"],
    [/^The last 10 blocks came about every (.+) minutes$/, "直近 10 ブロックは約 $1 分ごとに届きました"],
    [/^your machine recomputed every one of them itself — (.+) transaction\(s\) waiting to be included$/, "あなたのマシンがすべて自ら再計算しました — 記録待ちの取引 $1 件"],
    [/^(.+) attempts\/s$/, "$1 回試行/秒"],
    [/^· (.+) computer\(s\) · block (.+)$/, "· $1 台に接続 · ブロック $2"],
    [/^(.+) GiB$/, "$1 GiB"],
    [/^(.+) of (.+) blocks$/, "$1 / $2 ブロック"],
    [/^(.+) MiB$/, "$1 MiB"],
    [/^(.+) KiB$/, "$1 KiB"],
    [/^(\d+) B$/, "$1 B"],
    [/^the name (.+) was registered (\d+) block\(s\) ago: it can be added as a contact once (\d+) blocks deep, in a few minutes$/, "名前 $1 は $2 ブロック前に登録されたばかりです。$3 ブロックの深さになれば連絡先に追加できます(数分後)"],
    [/^Starting: checking the last blocks \((.+) of (.+)\)…$/, "起動中：最近のブロックを確認しています（$1 / $2）…"],
    [/^Starting: restoring pending transactions \((.+) of (.+)\)…$/, "起動中：保留中の取引を復元しています（$1 / $2）…"],
  ]
};
const I18N_PREFIXES = {"fr": {"Tor is starting: ": "Tor démarre\u00a0: ", "The Tor setting could not be changed: ": "Le réglage Tor n'a pas pu être changé : ", "Could not reach the node: ": "Impossible d'interroger le nœud : ", "Fee estimate failed: ": "Frais non estimés : ", "Information unavailable: ": "Informations indisponibles : ", "Could not read the balance again; payment stopped: ": "Solde non relu, envoi interrompu : ", "Name not saved: ": "Nom non enregistré : ", "The setting could not be changed: ": "Le réglage n'a pas pu être changé : ", "Mining could not be turned on: ": "Le minage n'a pas pu être activé : ", "Mining could not be turned off: ": "Le minage n'a pas pu être arrêté : ", "Could not read the balance again; nothing was opened: ": "Relecture du solde impossible\u00a0; rien n'a été ouvert\u00a0: ", "via Tor · ": "via Tor · ", "Arriving, not yours yet: + ": "En cours d'arrivée, pas encore à vous\u00a0: + ", "Amount added: ": "Montant ajouté\u00a0: ", "Technical detail: ": "Détail technique\u00a0: ", "This address is already in your contacts, as ": "Cette adresse est déjà dans vos contacts, sous le nom ", "Your contacts could not be read: ": "Vos contacts n'ont pas pu être lus\u00a0: ", "Another contact already has this name, or one that looks just like it: ": "Un autre contact porte déjà ce nom, ou un nom qui lui ressemble à s'y méprendre\u00a0: "}, "ja": {"Tor is starting: ": "Torを起動中: ", "Could not reach the node: ": "ノードに問い合わせできません: ", "Fee estimate failed: ": "手数料を見積れません: ", "Insufficient funds: ": "残高不足: ", "Name not saved: ": "名前を保存できませんでした: ", "Could not read the balance again; nothing was opened: ": "残高を再読み込みできなかったため、何も開設していません: ", "via Tor · ": "Tor経由 · ", "Arriving, not yours yet: + ": "到着中、まだ確定していません: + ", "Amount added: ": "追加額: ", "Technical detail: ": "技術的な詳細: ", "This address is already in your contacts, as ": "このアドレスはすでに連絡先にあります。名前: ", "Your contacts could not be read: ": "連絡先を読み込めませんでした: ", "The Tor setting could not be changed: ": "Tor の設定を変更できませんでした: ", "Information unavailable: ": "情報を取得できません: ", "Could not read the balance again; payment stopped: ": "残高を再取得できなかったため、送金を中止しました: ", "The setting could not be changed: ": "設定を変更できませんでした: ", "Mining could not be turned on: ": "マイニングを開始できませんでした: ", "Mining could not be turned off: ": "マイニングを停止できませんでした: ", "Another contact already has this name, or one that looks just like it: ": "別の連絡先がすでにこの名前、またはそっくりな名前を使っています: "}};
let LANG = "en";

// Dates and numbers follow the language too: "08/12/2025" does not read like
// "12/08/2025", and a Japanese reader expects "2025/08/12". Translating the
// words while leaving the numbers in another convention would be a job half
// done.
function q21Locale(){
  return LANG === "fr" ? "fr-FR" : (LANG === "ja" ? "ja-JP" : "en-US");
}

// Ordinary and no-break spaces collapse; the narrow no-break space that
// French puts in numbers ("51\u202f120") is kept, so that a translated
// number keeps its separator.
function q21Norm(s){ return s.replace(/[ \t\n\r\f\u00a0]+/g, " ").trim(); }

function q21Translate(src){
  const d = I18N[LANG];
  if (!d) return null;
  const n = q21Norm(src);
  let v = d[n];
  if (v === undefined){
    // Some messages carry a variable tail — an error, an amount. The fixed
    // part is then translated and the tail kept as is: better a half
    // translated sentence than a missing one.
    const pr = I18N_PREFIXES[LANG] || {};
    for (const k in pr){ if (n.startsWith(k)){ v = pr[k] + n.slice(k.length); break; } }
  }
  if (v === undefined){
    // Last chance: sentences built around a number. Exact matching can do
    // nothing for them — the number changes with every display — so the
    // variable parts are captured and only the rest is translated.
    for (const [pattern, template] of (I18N_PATTERNS[LANG] || [])){
      if (pattern.test(n)){ v = n.replace(pattern, template); break; }
    }
  }
  if (v === undefined) return null;
  // The original spacing is kept: the text is often stuck to a neighboring
  // tag, and eating it would shift the layout. A translation that brings its
  // own space at an end (French puts a no-break space before ":" after a
  // closing tag) replaces the source's there.
  const before = /^\s/.test(v) ? "" : src.match(/^\s*/)[0];
  const after = /\s$/.test(v) ? "" : src.match(/\s*$/)[0];
  return before + v + after;
}

function q21TranslateText(n){
  // A name a person chose, or a word read aloud, stays as it is: "open" is
  // a contact's name or a verification word there, not a channel state.
  const box = n.parentElement;
  if (box && box.closest('[translate="no"]')) return;
  // If the current value is exactly what we wrote, it is our own writing: the
  // original stays the original. Otherwise the page's script has just
  // written, and that new value becomes the source to translate. Without this
  // distinction, a refresh would translate a translation, or overwrite fresh
  // data.
  if (n.__q21set === undefined || n.nodeValue !== n.__q21set) n.__q21src = n.nodeValue;
  let v = n.__q21src;
  if (LANG !== "en"){ const t = q21Translate(n.__q21src); if (t !== null) v = t; }
  if (n.nodeValue !== v) n.nodeValue = v;
  n.__q21set = v;
}

const Q21_ATTRS = ["placeholder", "title", "aria-label"];

// Attributes follow the same rule as text: a value we did not set ourselves is
// a new source. The script changes some of them as it goes (the label of a
// switch says what a click will do), and a source cached once would keep
// translating the old label.
function q21TranslateAttrs(n){
  for (const a of Q21_ATTRS){
    if (!n.hasAttribute(a)) continue;
    const key = "__q21a_" + a, set = "__q21s_" + a;
    const cur = n.getAttribute(a);
    if (n[key] === undefined || cur !== n[set]) n[key] = cur;
    let v = n[key];
    if (LANG !== "en"){ const x = q21Translate(n[key]); if (x !== null) v = x; }
    if (cur !== v) n.setAttribute(a, v);
    n[set] = v;
  }
}

function q21TranslateNode(n){
  if (!n) return;
  if (n.nodeType === 3){ q21TranslateText(n); return; }
  if (n.nodeType !== 1) return;
  const t = n.tagName;
  if (t === "SCRIPT" || t === "STYLE") return;
  // The selector itself keeps its labels: the name of a language is written
  // in that language, not in the page's.
  if (n.id === "languages") return;
  if (n.getAttribute("translate") === "no") return;
  q21TranslateAttrs(n);
  for (const e of n.childNodes) q21TranslateNode(e);
}

let q21Title = null;

function q21ApplyLanguage(code){
  LANG = (code === "fr" || code === "ja") ? code : "en";
  document.documentElement.lang = LANG;
  try { sessionStorage.setItem("q21-language", LANG); } catch (e) {}
  if (q21Title === null) q21Title = document.title;
  const title = LANG === "en" ? null : q21Translate(q21Title);
  document.title = title === null ? q21Title : title;
  q21TranslateNode(document.body);
  const g = document.getElementById("languages");
  if (g) for (const b of g.querySelectorAll("button"))
    b.setAttribute("aria-pressed", b.dataset.lang === LANG ? "true" : "false");
}

(function q21InitLanguage(){
  // English unless a language was chosen earlier in this tab.
  let choice = null;
  try { choice = sessionStorage.getItem("q21-language"); } catch (e) {}
  const start = function(){
    const g = document.getElementById("languages");
    if (g) g.addEventListener("click", function(ev){
      const b = ev.target.closest("button[data-lang]");
      if (b) q21ApplyLanguage(b.dataset.lang);
    });
    q21ApplyLanguage(choice);
    // What the script writes afterwards must be translated too, or the chosen
    // language would be lost at the first data refresh.
    new MutationObserver(function(ms){
      if (LANG === "en") return;
      for (const m of ms){
        if (m.type === "characterData") q21TranslateNode(m.target);
        else if (m.type === "attributes"){ if (!m.target.closest("#languages")) q21TranslateAttrs(m.target); }
        else for (const n of m.addedNodes) q21TranslateNode(n);
      }
    }).observe(document.body, {childList:true, subtree:true, characterData:true,
                               attributes:true, attributeFilter:Q21_ATTRS});
  };
  if (document.readyState === "loading")
    document.addEventListener("DOMContentLoaded", start);
  else start();
})();
"use strict";

// ---------------------------------------------------------------------------
// Access token
// ---------------------------------------------------------------------------
//
// The launcher opens the browser on .../#<token>. The fragment is never sent
// to the server: no intermediary's log, no Referer header. It is read once,
// the address bar is erased at once — a screenshot, a shared tab or an
// autocompletion must not carry the secret away — and then it lives in a
// variable, and nowhere else.

const RPC = "/rpc";
const UNITS_PER_Q21 = 100000000n;

let token = null;
let counter = 0;
let currentAddress = null;
let preparedSend = null;
let refreshing = false;

// The token survives a refresh and the closing of the tab, as long as the
// program runs — and nothing else.
//
// The first version kept it in a plain variable. An F5 — everyone's reflex in
// front of a page that seems frozen — lost it, and the wallet became unusable
// until the launcher was restarted. That is exactly what happened to the
// first user. The second one stored it in `sessionStorage`, which dies with
// the tab: that was enough as long as the launcher's link could be reopened.
// It no longer can — it works only once — and closing the tab then cut the
// user off from their own wallet until the restart.
//
// `localStorage` is what remains, and it deserves a justification:
//
// - it is **partitioned by origin**, and the origin contains the port, which
//   the launcher draws at random on each start. What is written there is
//   therefore only good for that run;
// - the token itself is short-lived: the launcher draws a fresh one of
//   thirty-two bytes on each launch, and the old one no longer opens
//   anything. What remains in the browser after shutdown is an inert string,
//   erased at the first 401;
// - only the user's browser profile contains it — not the command line, not
//   the history, not a log.
//
// What is still refused: the token staying in the **address bar**, hence in
// the browser history, in an intermediary's logs and in the `Referer` header.
// The fragment is erased as soon as it is read.
//
// No wallet secret — neither seed nor passphrase — goes through there. A
// session token is not a key.
const SESSION_KEY = "q21-token";

// Every access to storage goes through here, and through the single key above.
function storage(){
  try { return window.localStorage; } catch (e) { return null; }
}

function storedToken(){
  try { const r = storage(); return r ? r.getItem(SESSION_KEY) : null; } catch (e) { return null; }
}

function keepToken(v){
  token = v;
  try { const r = storage(); if (v && r) r.setItem(SESSION_KEY, v); } catch (e) { /* refused by the browser: never mind */ }
}

function forgetToken(){
  token = null;
  try { const r = storage(); if (r) r.removeItem(SESSION_KEY); } catch (e) { /* nothing to do */ }
}

// --- The fragment no longer carries the token: it carries a launch token.
//
// The address opened by the launcher goes through the browser's command line,
// which other accounts on the machine can read. What it carries is therefore
// good only once: the page exchanges it, here, for the session token, and the
// node destroys it. Until the exchange is done, the calls wait — otherwise the
// first one would leave without a token.
let exchange = null;

async function exchangeLaunchToken(launchToken){
  try {
    const r = await fetch("/session", {method:"POST",
      headers:{"Content-Type":"application/json", "Authorization":"Bearer " + launchToken}});
    if (r.ok){ const d = await r.json(); keepToken(d.token); return; }
  } catch (e) { /* the node does not answer yet: the 401 that follows will open the panel */ }
  // The link has already been used. If this origin kept the token of the
  // current session — the tab was closed and then reopened from the history
  // — it resumes without asking anything. If it has expired, the 401 that
  // follows erases it and opens the panel.
  const kept = storedToken();
  if (kept){ token = kept; return; }
  showError("This link has already been used, or has expired. Start the wallet again to get a new one.");
}

(function readToken(){
  const f = location.hash.slice(1);
  if (f) {
    history.replaceState(null, "", location.pathname);
    let v = f;
    try { v = decodeURIComponent(f); } catch (e) { v = f; }
    exchange = exchangeLaunchToken(v);
    return;
  }
  // No fragment: a refresh, a page opened manually, or a tab reopened while
  // the program is still running.
  const kept = storedToken();
  if (kept) token = kept;
})();

function headers(){
  const h = {"Content-Type":"application/json"};
  if (token) h["Authorization"] = "Bearer " + token;
  return h;
}

function askForToken(){
  const p = document.getElementById("token-panel");
  p.hidden = false;
  document.getElementById("token-input").focus();
}

// The body is assembled by hand rather than by JSON.stringify on an object:
// an amount is an exact integer, and the only safe way to write it is to
// concatenate its digits. Going through an intermediate `Number` means
// accepting that above 2^53 the value sent is no longer the one that was
// confirmed.
function requestBody(method, params){
  const p = (typeof params === "string") ? params : JSON.stringify(params || {});
  return '{"jsonrpc":"2.0","id":' + (++counter) +
         ',"method":' + JSON.stringify(method) + ',"params":' + p + '}';
}

// --- The run this page talks to.
//
// Every answer of the wallet to this page carries the id of its run
// (X-Q21-Run). A tab left open after the wallet stopped kept calling its
// port, and whoever listened there next — another account's program — was
// shown in it as the wallet: its receiving address, its balance, the backup
// code typed to check it (red-team campaign 9). The page now keeps the first
// run it sees, and stops for good at an answer from another run, or from no
// run at all, and when calls have reached nothing for four seconds in a row
// (one failure may be a passing one; the refresh, three calls at once, calls
// again within six seconds, so a count of failures would have been met by a
// single passing one). A failed call is never sent again: it may have been
// carried out.
let runId = null;
let pageEnded = false;
let closing = false;
let unreachedSince = null;
const UNREACHED_FOR_MS = 4000;

function endPage(){
  if (pageEnded) return;
  pageEnded = true;
  try { clearInterval(heartbeat); } catch (e) { /* not started yet */ }
  forgetToken();
  if (closing) return;
  document.getElementById("error").hidden = true;
  document.getElementById("ended").hidden = false;
  document.getElementById("ended").scrollIntoView({block: "nearest"});
}

async function call(method, params){
  if (exchange){ await exchange; exchange = null; }
  if (pageEnded) throw new Error("the wallet has stopped");
  let r;
  try{
    r = await fetch(RPC, {method:"POST", headers: headers(), body: requestBody(method, params)});
  }catch(e){
    const now = Date.now();
    if (unreachedSince === null) unreachedSince = now;
    if (closing || now - unreachedSince >= UNREACHED_FOR_MS){
      endPage();
      throw new Error("the wallet has stopped");
    }
    throw new Error("the wallet does not answer");
  }
  unreachedSince = null;
  // A 401 returns plain text, not JSON: reading it as JSON would hide the
  // real cause behind a parse error.
  if (r.status === 401){
    forgetToken();
    askForToken();
    throw new Error("access token missing or rejected");
  }
  if (r.ok){
    const run = r.headers.get("X-Q21-Run");
    if (!run || (runId !== null && run !== runId)){
      endPage();
      throw new Error("the wallet has stopped");
    }
    runId = run;
  }
  const j = await r.json();
  if (j.error){
    // A node still starting answers every call with what its start is
    // doing (code -32006, HTTP 503): shown as such, never as a node that
    // does not answer. The page asks again at its next refresh.
    if (j.error.code === -32006){
      const e = new Error(startingText(j.error.data));
      e.starting = true;
      throw e;
    }
    throw new Error(j.error.message);
  }
  return j.result;
}

// What a starting node is doing, in the page's words: the phases with a
// count (the last blocks checked again, the saved pending transactions put
// back) say how far they are.
function startingText(d){
  const done = Number(d && d.done) || 0;
  const total = Number(d && d.total) || 0;
  const n = x => x.toLocaleString(q21Locale());
  const phase = d && d.phase;
  if (phase === "checking the last blocks" && total > 0)
    return "Starting: checking the last blocks (" + n(done) + " of " + n(total) + ")…";
  if (phase === "restoring pending transactions" && total > 0)
    return "Starting: restoring pending transactions (" + n(done) + " of " + n(total) + ")…";
  return "Starting…";
}

// ---------------------------------------------------------------------------
// Escaping
// ---------------------------------------------------------------------------
//
// Everything that comes from the node is treated as hostile: an address, an
// error message, a transaction kind. `render` escapes by default; an intended
// markup fragment must declare itself through `raw`. The invariant does not
// rest on each caller's discipline, it rests on the type.

const esc = s => String(s).replace(/[&<>"']/g, c =>
  ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const raw = h => ({__html: h});
const render = x => (x && x.__html !== undefined) ? x.__html : esc(x);

// A markup fragment assembled right here, in which every variable value has
// already gone through `esc`. It declares itself: an interpolation that names
// neither `esc`, nor `render`, nor `html` is a forgotten interpolation, and a
// test checks it on the served page.
const html = f => render(raw(f));

// `trunc` shortened hashes for display. Nothing calls it any more: a hash that
// cannot be carried into the explorer's search is useless, and the two places
// that used it now show the full hash with a copy button. The function stays
// written here because this page's escaping rule names it among the safe
// outputs, and a future truncated display must go through it rather than
// through an improvised `slice`.
const trunc = (h,n)=> h ? esc(String(h).slice(0, n||16))+"…" : "—";
// Local time, as the Mine tab shows it: the same block must not appear an
// hour apart in two tabs. The locale follows the language chosen.
const date = t => new Date(Number(t) * 1000).toLocaleString(q21Locale(), {year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit"});

// A waiting time in blocks, translated into human time.
//
// The node gives the interval targeted by the protocol; it is not copied here,
// so that there is only one place in the world where that figure is written.
function blocksDuration(blocks, info){
  const t = Number(info && info.target_interval_seconds) || 120;
  return aboutSeconds(Math.max(0, Number(blocks) || 0) * t);
}

// A wait in seconds, in the same words.
function aboutSeconds(seconds){
  const sec = Math.max(0, Number(seconds) || 0);
  if (sec < 90) return "about " + Math.round(sec) + " s";
  if (sec < 5400) return "about " + Math.round(sec / 60) + " min";
  if (sec < 172800) return "about " + (sec / 3600).toFixed(1) + " h";
  return "about " + (sec / 86400).toFixed(1) + " days";
}

// A quantity of bytes, in the unit in which a human recognizes it. Powers of
// 1024, not of 1000: that is how a memory stick is counted, and memory is what
// this is about.
function formatBytes(n){
  n = Number(n) || 0;
  if (n >= 1073741824) return (n / 1073741824).toFixed(2) + " GiB";
  if (n >= 1048576)    return (n / 1048576).toFixed(0) + " MiB";
  if (n >= 1024)       return (n / 1024).toFixed(0) + " KiB";
  return String(Math.round(n)) + " B";
}

function tile(k,v,n){
  const foot = n ? `<div class="n">${render(n)}</div>` : "";
  return `<div class="tile"><div class="k">${esc(k)}</div>
          <div class="v">${render(v)}</div>${html(foot)}</div>`;
}

// ---------------------------------------------------------------------------
// Amounts: no float, ever
// ---------------------------------------------------------------------------
//
// There are 100,000,000 indivisible units per Q21. Reading a balance in
// floating point silently loses units, and a currency that rounds lies. All
// the arithmetic is done on arbitrarily large integers, and the conversion
// from human input splits the string on the decimal point without ever
// passing it through a floating-point number.

function unitsFromQ21(input){
  let t = String(input).trim().replace(/[ \u00a0\u202f_]/g, "").replace(",", ".");
  if (t === "" || t === ".") return null;
  if (!/^[0-9]*\.?[0-9]*$/.test(t)) return null;
  const p = t.split(".");
  const whole = p[0] === "" ? "0" : p[0];
  const frac = p.length > 1 ? p[1] : "";
  if (frac.length > 8) return null;
  const padded = (frac + "00000000").slice(0, 8);
  return BigInt(whole) * UNITS_PER_Q21 + BigInt(padded);
}

function q21FromUnits(u){
  const n = BigInt(u);
  const e = n / UNITS_PER_Q21;
  const f = n % UNITS_PER_Q21;
  return e.toString() + "." + f.toString().padStart(8, "0");
}

// Amounts arrive from the node in two fields: `units` (integer) and `q21`
// (string already formatted). The units are taken, the only value one can
// compute with. `Json::u64` switches to a string above i64::MAX: `BigInt`
// accepts both forms, a `Number` would lose half of them.
function unitsOf(m){
  return BigInt((m && typeof m === "object") ? m.units : m);
}

function bigAmount(q21){
  const s = String(q21);
  const i = s.indexOf(".");
  if (i < 0) return `<span class="big">${esc(s)}</span><span class="unit">Q21</span>`;
  return `<span class="big">${esc(s.slice(0,i))}<span class="cents">${esc(s.slice(i))}</span></span>` +
         `<span class="unit">Q21</span>`;
}

// ---------------------------------------------------------------------------
// Tabs
// ---------------------------------------------------------------------------

const VIEWS = ["balance","mine","receive","network","send","channels","activity","info"];

function show(name){
  holdLeave();
  for (const v of VIEWS){
    document.getElementById("view-" + v).hidden = (v !== name);
  }
  for (const b of document.querySelectorAll("#tabs button")){
    b.classList.toggle("active", b.dataset.view === name);
  }
  if (name === "send" && !document.getElementById("fee-field").value) estimateFee();
  if (name === "send") loadBook();
  if (name === "activity") loadActivity();
  if (name === "info") loadInfo();
  else {
    forgetBackupCode();
    backupSay("");
  }
  if (name === "receive") listAddresses();
  if (name === "mine") loadMining();
  if (name === "network") loadNetwork();
  if (name === "channels") loadChannels();
  if (name === "send" || name === "activity") heldRefresh(false);
}

document.getElementById("tabs").addEventListener("click", ev => {
  const b = ev.target.closest("button[data-view]");
  if (b) show(b.dataset.view);
});

// The balance's quick actions: the three things people come for nine times
// out of ten, one gesture away from the figure they just read.
document.addEventListener("click", ev => {
  const b = ev.target.closest("button[data-go]");
  if (b) show(b.dataset.go);
});

document.getElementById("token-form").addEventListener("submit", ev => {
  ev.preventDefault();
  const field = document.getElementById("token-input");
  const v = field.value.trim();
  if (!v) return;
  keepToken(v);
  field.value = "";
  document.getElementById("token-panel").hidden = true;
  refresh();
});

// ---------------------------------------------------------------------------
// Balance and syncing
// ---------------------------------------------------------------------------
//
// A wallet that shows a wrong figure without saying so is a wallet that lies.
// As long as the node is not synced, the banner stays visible: it does not
// close by itself and cannot be closed by hand.

function showError(message){
  // A stopped wallet says so once, in its own banner.
  if (pageEnded) return;
  document.getElementById("error").hidden = false;
  document.getElementById("error-detail").textContent = message;
}

async function refresh(){
  if (refreshing) return;
  refreshing = true;
  try{
    const [sync, balance, info] = await Promise.all([
      call("getsyncstatus"), call("getbalance"), call("getinfo")
    ]);
    document.getElementById("error").hidden = true;
    // A clock running late: said once peers show it, gone once they no
    // longer do.
    const late = info.clock_behind_seconds == null ? 0 : Number(info.clock_behind_seconds);
    document.getElementById("clock-banner").hidden = !(late > 0);
    document.getElementById("clock-detail").textContent = late > 0 ? "Gap seen: " + aboutSeconds(late) + "." : "";
    // The node announces "Testnet" (the Debug name of the enum). So the
    // comparison is done in lowercase: the first version compared with an
    // exact "testnet" and the badge showed the raw value it believed it was
    // translating.
    document.getElementById("network").textContent =
      String(info.network).toLowerCase() === "testnet" ? "testnet" : info.network;
    pulse(sync);

    // --- The catch-up banner.
    //
    // It does not announce "restore in progress": the node does not know
    // that, and claiming it would be making it up. It announces what is
    // really happening — the chain is being caught up — and then adds a
    // **conditional** line for whoever has just restored. The conditional is
    // true in both cases.
    const banner = document.getElementById("sync-banner");
    if (sync.synced){
      banner.hidden = true;
    } else {
      banner.hidden = false;
      const here = Number(sync.height), there = Number(sync.network_height) || 1;
      const alone = Number(sync.peers) === 0;

      // --- Alone for two opposite reasons, which used to look the same.
      //
      // A node without peers either has nobody's address, or it knocked and
      // nobody opened. The first case is fixed in two lines; the second
      // requires looking at the server or the network. As long as both said
      // "no computer reachable", the newcomer concluded that the network was
      // dead — when a file was all that was missing. That is the most likely
      // way to give up on a first launch, and the only one the page could
      // prevent on its own.
      const blind = alone && Number(info.configured_bootstrap) === 0;

      // --- Without peers, there is nothing to measure.
      //
      // The bar showed "210 of 210" and filled up entirely under a waiting
      // title: a finished progress for an operation that had not started. A
      // node without peers does not know the network's height; it knows its
      // own, and that is all. So the measure is hidden rather than showing a
      // false one.
      document.getElementById("catchup-measure").hidden = alone;
      document.getElementById("catchup-title").textContent = blind
        ? "No bootstrap address: this node is not looking for anyone"
        : alone
        ? "Waiting for a computer to ask for the chain"
        : "Catching up on chain history";
      if (!alone){
        const pct = Math.max(0, Math.min(100, (here / there) * 100));
        document.getElementById("catchup-bar").style.width = pct.toFixed(1) + "%";
        document.getElementById("catchup-position").textContent =
          here.toLocaleString(q21Locale()) + " of " + there.toLocaleString(q21Locale()) + " blocks";
        // The speed comes from the same derivative as the network's; without
        // it, no duration is announced, rather than making one up.
        document.getElementById("catchup-speed").textContent =
          blockSpeed > 0.05
            ? blockSpeed.toFixed(1) + " blocks/s · " + timeLeft(Number(sync.blocks_remaining))
            : "measuring speed";
      }
      document.getElementById("sync-note").textContent = sync.note;
      // A wallet that has derived almost nothing and is catching up with the
      // chain is very probably a restore. It is not claimed: the line speaks
      // to the user through a condition they will recognize. Except when the
      // node is blind: promising that the funds will come back "at the end of
      // this step" would be false reassurance, since the step cannot start.
      document.getElementById("catchup-restored").hidden =
        blind || Number(balance.derived_addresses) > 2;
      document.getElementById("sync-detail").textContent = blind
        ? "The program contains no server address, and that is deliberate: " +
          "an address hard-coded into distributed software would become a permanent " +
          "dependency on whoever controls it. It is provided separately, in a file " +
          "you can edit. Create q21-data/bootstrap.txt next to the program, " +
          "add the line bootstrap.q21.dev:21121 to it, then restart. JOIN.md, which ships " +
          "with the program, explains this step and how to add more entry points."
        : alone
        ? "Your machine has verified " + here.toLocaleString(q21Locale()) + " block(s), but " +
          "with no one to talk to it cannot know whether there are more. " +
          "The displayed balance may therefore be incomplete."
        : sync.peers + " computer(s) connected. What is shown below only " +
          "counts blocks already verified by this machine.";
    }

    document.getElementById("balance-big").innerHTML = bigAmount(balance.spendable.q21);
    // What is set aside for payments waiting to leave, shown apart; their
    // list is read with this same refresh, while it is in view.
    heldUnits = heldOf(balance);
    paintHeldBalance();
    heldRefresh(false);
    document.getElementById("balance-note").textContent =
      sync.synced ? "" : "incomplete figure, see the warning above";

    const total = unitsOf(balance.spendable) + unitsOf(balance.immature);
    // --- "When?": the only question one asks in front of a locked balance.
    //
    // The tile announced a pending amount without ever saying when it would be
    // released. A miner saw their earnings rise and their available balance
    // stay at zero for hours, with nothing to go by: several took it for a
    // fault. So the next release is announced, in blocks and in time.
    const pendingNote = balance.next_maturity_blocks !== undefined
      ? "next release: " + esc(balance.next_maturity_amount.q21) +
        " Q21 in " + esc(String(balance.next_maturity_blocks)) + " block(s), " +
        blocksDuration(balance.next_maturity_blocks, info) + " — at block " +
        esc(String(balance.next_maturity_height))
      : "mining rewards: they belong to you, but cannot be used yet";
    document.getElementById("balance-tiles").innerHTML =
      tile("Awaiting maturity", esc(balance.immature.q21) + " Q21", pendingNote) +
      tile("Total held", esc(q21FromUnits(total)) + " Q21", "available and pending combined") +
      tile("Blocks verified", info.height,
            "your machine recomputed every one of them itself — " + info.mempool +
            " transaction(s) waiting to be included");
  }catch(e){
    showError(e.starting ? e.message : "Could not reach the node: " + e.message);
  }finally{
    refreshing = false;
  }
}

// ---------------------------------------------------------------------------
// Receive
// ---------------------------------------------------------------------------

function chunks(a, n){
  const t = String(a);
  const size = n || 8;
  const out = [];
  for (let i = 0; i < t.length; i += size) out.push(t.slice(i, i + size));
  return out;
}

document.getElementById("new-address-button").addEventListener("click", async () => {
  const zone = document.getElementById("new-address-zone");
  zone.innerHTML = `<p class="help">Requesting…</p>`;
  try{
    const a = await call("getnewaddress");
    currentAddress = a.address;
    const warning = a.one_time
      ? `<div class="warn"><h3>Single-use address</h3><p>${esc(a.warning)}</p></div>`
      : `<div class="note"><h3>Reuse</h3><p>${esc(a.warning)}</p></div>`;
    zone.innerHTML = `
      <div class="address">
        <div class="chunks">${chunks(a.address, 8).map(g=>`<span class="chunk">${esc(g)}</span>`).join("")}</div>
        <button type="button" class="copy-address" id="copy-button">copy</button>
      </div>
      ${html(warning)}
      <div class="note"><h3>Scheme</h3><p>${esc(a.scheme)} — this address can only be spent by a signature of this scheme.</p></div>`;
    document.getElementById("copy-button").addEventListener("click", ev => copyText(currentAddress, ev.target));
    // The new address joins the address book right away, and its name field
    // opens: this is the moment when one still knows who it is for.
    try{
      bookFilter = "";
      document.getElementById("address-filter").value = "";
      await listAddresses();
      const fresh = book.find(e => e.address === a.address);
      if (fresh){
        const z = document.querySelector('[data-edit="' + fresh.key_index + '"]');
        if (z){ z.hidden = false; z.querySelector("input").focus(); }
      }
    }catch(_){}
  }catch(e){
    zone.innerHTML = `<div class="warn"><h3>Address not created</h3><p>${esc(e.message)}</p></div>`;
  }
});

async function copyText(text, button){
  // The label comes back as it was: "Copy", "copy" or "Copy the address".
  // A second press within the two seconds keeps the first label, not
  // "copied".
  const label = button.__q21label !== undefined ? button.__q21label : button.textContent;
  button.__q21label = label;
  const reset = () => setTimeout(()=>{ button.textContent = label; button.__q21label = undefined; }, 2000);
  try{
    if (navigator.clipboard && navigator.clipboard.writeText){
      await navigator.clipboard.writeText(text);
    } else {
      const z = document.createElement("textarea");
      z.value = text;
      document.body.appendChild(z);
      z.select();
      document.execCommand("copy");
      z.remove();
    }
    button.textContent = "copied";
  }catch(e){
    button.textContent = "the browser blocked copying";
  }
  reset();
}

// ---------------------------------------------------------------------------
// Send
// ---------------------------------------------------------------------------

// Whether the last estimate left the fee field empty because the network is
// full: above the automatic cap, or no room at all. "Review" then offers to
// keep the payment, as the simple mode does, instead of calling an empty
// field an unreadable fee (review of 0.6.7).
let feeAboveCap = false;

async function estimateFee(){
  const help = document.getElementById("fee-help");
  const n = document.getElementById("inputs-field").value.trim();
  const inputs = /^[0-9]+$/.test(n) ? Math.min(Math.max(parseInt(n, 10), 1), 100) : 2;
  // One output per recipient, plus the change: the fee follows the number of
  // recipients when the payment has several.
  const recipients = 1 + document.querySelectorAll("#extra-recipients .extra-recipient").length;
  const outputs = recipients + 1;
  // The speed chosen: one of three fixed words, never free text.
  const chosen = document.getElementById("priority-field").value;
  const priority = ["economy", "normal", "fast"].includes(chosen) ? chosen : "normal";
  try{
    const f = await call("estimatefee", '{"inputs":' + inputs + ',"outputs":' + outputs + ',"priority":"' + priority + '"}');
    // Above the cap, nothing is written in the fee field: what the network
    // asks then is shown, never paid unless typed by hand (review of 0.6.6).
    if (f.above_automatic_cap){
      feeAboveCap = true;
      document.getElementById("fee-field").value = "";
      help.textContent = "The network is full: getting in now costs more than the wallet pays on its own. Wait a few blocks, or type a fee yourself."
        + (f.required_fee ? " Fee needed now: " + f.required_fee.q21 + " Q21." : "");
    } else {
      feeAboveCap = false;
      document.getElementById("fee-field").value = f.suggested_fee.q21;
      help.textContent = "Calculated automatically. You can change it.";
    }
  }catch(e){
    feeAboveCap = false;
    help.textContent = "Fee estimate failed: " + e.message;
  }
}

document.getElementById("estimate-button").addEventListener("click", estimateFee);
document.getElementById("priority-field").addEventListener("change", estimateFee);

// ---------------------------------------------------------------------------
// My contacts: the addresses kept to send to
// ---------------------------------------------------------------------------
//
// The node checks each address (its checksum and network) and keeps the book
// sealed in the wallet file. This view lists it, offers it above the address
// field, and adds, renames and removes, each after a confirmation.

let addressBook = [];
let bookBusy = false;

function bookKey(a){ return String(a || "").trim().toLowerCase(); }

function bookName(address){
  const k = bookKey(address);
  const e = addressBook.find(x => bookKey(x.address) === k);
  return e ? String(e.name) : null;
}

// Whether the contact at this address has a name that looks like another's.
function bookTwin(address){
  const k = bookKey(address);
  const e = addressBook.find(x => bookKey(x.address) === k);
  return !!(e && e.looks_like);
}

// What a refusal of the node means for the book, in words anyone reads.
function bookProblem(message){
  const m = String(message);
  const kept = m.match(/already in your contacts, as (.+)$/);
  if (kept) return "This address is already in your contacts, as " + kept[1] + ".";
  if (/another network/i.test(m)) return "This address belongs to another network.";
  if (/invalid address/i.test(m)) return "Invalid address: a character is probably mistyped.";
  if (/name is empty/i.test(m)) return "Give this contact a name.";
  const twin = m.match(/already has this name, or one that looks just like it: (.+)$/);
  if (twin) return "Another contact already has this name, or one that looks just like it: " + twin[1] + ".";
  if (/already has this name/i.test(m)) return "Another contact already has this name, or one that looks just like it.";
  if (/imitate letters/i.test(m)) return "This name is written with characters that imitate letters: write it with ordinary letters.";
  if (/contacts are full/i.test(m)) return "Your contacts are full: remove one first.";
  if (/unknown contact/i.test(m)) return "This contact no longer exists.";
  return null;
}

function bookNote(markup){
  document.getElementById("book-result").innerHTML = markup || "";
}

function bookRefusal(title, e){
  const m = String(e && e.message !== undefined ? e.message : e);
  const plain = bookProblem(m);
  const words = plain ? `<p class="help">${esc("Technical detail: " + m)}</p>` : "";
  return `<div class="warn"><h3>${esc(title)}</h3><p>${esc(plain || m)}</p>${html(words)}</div>`;
}

let bookRound = 0;
async function loadBook(){
  const round = ++bookRound;
  try{
    const list = await call("addressbooklist");
    if (round !== bookRound) return;
    addressBook = Array.isArray(list) ? list : [];
  }catch(e){
    // A newer read is on its way: its answer, not this error, is shown.
    if (round !== bookRound) return;
    document.getElementById("book-list").innerHTML =
      `<p class="help">${esc("Your contacts could not be read: " + e.message)}</p>`;
    return;
  }
  paintBook();
}

function paintBook(){
  const pick = document.getElementById("book-pick");
  const select = document.getElementById("book-select");
  pick.hidden = !addressBook.length;
  select.innerHTML = `<option value="">Choose a contact…</option>` + addressBook.map(e =>
    `<option value="${esc(e.address)}" translate="no">${esc((e.looks_like ? "⚠ " : "") + e.name)}</option>`).join("");
  const list = document.getElementById("book-list");
  if (!addressBook.length){
    list.innerHTML = `<p class="help">No contact yet. Add the addresses you send to, to find them again in one click.</p>`;
    return;
  }
  list.innerHTML = addressBook.map(e => `
    <div class="book-row" data-row="${esc(e.address)}">
      <div class="book-who"><b translate="no">${esc(e.name)}</b>${html(e.note ? `<span class="help" translate="no"> — ${esc(e.note)}</span>` : "")}</div>
      <div class="clip">${esc(e.address)}</div>
      ${html(e.looks_like ? `<p class="help warn-line"><span>⚠ Looks like another contact: </span><b translate="no">${esc(e.looks_like)}</b><span>. Check the address before paying.</span></p>` : "")}
      <div class="buttons">
        <button type="button" class="flat" data-book-send="${esc(e.address)}">Send</button>
        <button type="button" class="flat" data-book-rename="${esc(e.address)}">Rename</button>
        <button type="button" class="flat" data-book-remove="${esc(e.address)}">Remove</button>
      </div>
      <div data-book-zone="${esc(e.address)}"></div>
    </div>`).join("");
}

function bookEntry(address){
  return addressBook.find(x => x.address === address) || null;
}

document.getElementById("book-select").addEventListener("change", ev => {
  const a = ev.target.value;
  if (!a) return;
  document.getElementById("address-field").value = a;
  // Back to "Choose a contact…", so the same contact can be chosen again.
  ev.target.value = "";
  document.getElementById("amount-field").focus();
});

// Adding: the form, then a confirmation, then the node checks and keeps it.
let preparedBook = null;
document.getElementById("book-form").addEventListener("submit", ev => {
  ev.preventDefault();
  bookNote("");
  const name = document.getElementById("book-name").value.trim();
  const address = document.getElementById("book-address").value.trim();
  const note = document.getElementById("book-note").value.trim();
  const zone = document.getElementById("book-confirm");
  if (!name){ zone.innerHTML = `<div class="warn"><p>Give this contact a name.</p></div>`; return; }
  if (!address){ zone.innerHTML = `<div class="warn"><p>Paste the address of this contact.</p></div>`; return; }
  preparedBook = {name: name, address: address, note: note};
  document.getElementById("book-form").hidden = true;
  zone.innerHTML = `
    <div class="note">
      <h3>Save this contact?</h3>
      <div class="recap">
        <div class="l"><span class="k">Contact name</span><span class="v" translate="no">${esc(name)}</span></div>
        <div class="l"><span class="k">Address</span><span class="v">${esc(address)}</span></div>
        ${html(note ? `<div class="l"><span class="k">What is it for?</span><span class="v" translate="no">${esc(note)}</span></div>` : "")}
      </div>
      <p class="help">Check the address character by character: a payment to a wrong address cannot be undone.</p>
      <div class="buttons">
        <button type="button" class="secondary" id="book-back">Back</button>
        <button type="button" class="action" id="book-save">Save this contact</button>
      </div>
    </div>`;
});

function bookFormReset(keep){
  preparedBook = null;
  document.getElementById("book-confirm").innerHTML = "";
  document.getElementById("book-form").hidden = false;
  if (!keep){
    for (const id of ["book-name", "book-address", "book-note"]) document.getElementById(id).value = "";
  }
}

document.getElementById("book-confirm").addEventListener("click", async ev => {
  if (ev.target.closest("#book-back")){ bookFormReset(true); return; }
  if (!ev.target.closest("#book-save") || !preparedBook || bookBusy) return;
  const p = preparedBook;
  bookBusy = true;
  try{
    const r = await call("addressbookadd", {name: p.name, address: p.address, note: p.note});
    bookFormReset(false);
    document.getElementById("book-add").open = false;
    bookNote(`<div class="note"><h3>✓ Contact saved</h3><p translate="no">${esc(String(r.name))}</p></div>`);
    await loadBook();
  }catch(e){
    bookFormReset(true);
    bookNote(bookRefusal("Contact not saved", e));
  }finally{
    bookBusy = false;
  }
});

// The list: send, rename, remove; renaming and removing ask first.
document.getElementById("book-list").addEventListener("click", async ev => {
  const t = ev.target;
  const send = t.closest("[data-book-send]");
  if (send){
    document.getElementById("address-field").value = send.dataset.bookSend;
    document.getElementById("book-select").value = "";
    document.getElementById("send-form").scrollIntoView({block: "start"});
    document.getElementById("amount-field").focus();
    return;
  }
  const ren = t.closest("[data-book-rename]");
  if (ren){
    const e = bookEntry(ren.dataset.bookRename);
    const zone = [...document.querySelectorAll("[data-book-zone]")].find(z => z.dataset.bookZone === ren.dataset.bookRename);
    if (!e || !zone) return;
    zone.innerHTML = `
      <form class="book-edit" autocomplete="off">
        <label>Contact name<input type="text" data-edit-name maxlength="64" spellcheck="false" autocomplete="off"></label>
        <label>What is it for? (optional)<input type="text" data-edit-note maxlength="120" spellcheck="false" autocomplete="off"></label>
        <div class="buttons">
          <button type="button" class="secondary" data-book-cancel>Back</button>
          <button type="submit" class="action">Save</button>
        </div>
      </form>`;
    zone.querySelector("[data-edit-name]").value = e.name;
    zone.querySelector("[data-edit-note]").value = e.note || "";
    zone.querySelector("form").addEventListener("submit", async sub => {
      sub.preventDefault();
      if (bookBusy) return;
      bookBusy = true;
      try{
        await call("addressbookupdate", {
          address: e.address,
          name: zone.querySelector("[data-edit-name]").value.trim(),
          note: zone.querySelector("[data-edit-note]").value.trim()
        });
        bookNote(`<div class="note"><h3>✓ Contact saved</h3></div>`);
        await loadBook();
      }catch(err){
        bookNote(bookRefusal("Contact not saved", err));
      }finally{
        bookBusy = false;
      }
    });
    return;
  }
  const rem = t.closest("[data-book-remove]");
  if (rem){
    const e = bookEntry(rem.dataset.bookRemove);
    const zone = [...document.querySelectorAll("[data-book-zone]")].find(z => z.dataset.bookZone === rem.dataset.bookRemove);
    if (!e || !zone) return;
    zone.innerHTML = `
      <div class="warn">
        <p>Remove this contact? The address itself is not affected.</p>
        <div class="buttons">
          <button type="button" class="secondary" data-book-cancel>Back</button>
          <button type="button" class="action" data-book-confirm-remove>Yes, remove</button>
        </div>
      </div>`;
    zone.querySelector("[data-book-confirm-remove]").addEventListener("click", async () => {
      if (bookBusy) return;
      bookBusy = true;
      try{
        await call("addressbookremove", {address: e.address});
        bookNote(`<div class="note"><h3>✓ Contact removed</h3></div>`);
        await loadBook();
      }catch(err){
        bookNote(bookRefusal("Contact not removed", err));
      }finally{
        bookBusy = false;
      }
    });
    return;
  }
  const cancel = t.closest("[data-book-cancel]");
  if (cancel){
    const zone = cancel.closest("[data-book-zone]");
    if (zone) zone.innerHTML = "";
  }
});

// After a payment to an address that is not a contact yet: one button to
// keep it, which opens the form with the address already in it.
function offerToKeep(address){
  if (!address || bookName(address) !== null) return "";
  return `<p><button type="button" class="secondary" data-keep="${esc(address)}">Save this address in My contacts</button></p>`;
}

function openKeepForm(address){
  bookFormReset(false);
  document.getElementById("book-address").value = address;
  const add = document.getElementById("book-add");
  add.open = true;
  add.scrollIntoView({block: "start"});
  document.getElementById("book-name").focus();
}

document.getElementById("send-result").addEventListener("click", ev => {
  const b = ev.target.closest("[data-keep]");
  if (!b) return;
  openKeepForm(b.dataset.keep);
});

// The button that gathers small coins, and what it does.
function gatherOffer(){
  return `<p><button type="button" class="action" id="gather-button">Gather my small coins</button></p>
         <p class="help">One transaction gathers up to a hundred of your smallest coins into a single one, paid to yourself. After the next block, send again; if the amount still needs too many coins, gather once more.</p>`;
}

// What a refusal of the node means, in words anyone reads; the node's own
// words follow in small print. A message not listed here is shown as it is.
function sendProblem(message){
  const m = String(message);
  if (/the fee is now/i.test(m))
    return "The fee had to rise slightly: what would come back to you as change is too small to keep. Raise the fee to the amount shown, or change the amount slightly.";
  if (/WrongNetwork/i.test(m))
    return "This address belongs to another network: nothing can be sent to it from here.";
  if (/invalid address/i.test(m))
    return "Invalid address: a character is probably mistyped.";
  if (/insufficient funds/i.test(m))
    return "Your balance is too low for this amount and the fee.";
  if (/SpendConflict|already used by sends waiting/i.test(m))
    return "A previous payment is not confirmed yet. Wait for the next block (about 2 minutes), then try again.";
  if (/more coins than one transaction/i.test(m))
    return "This amount needs too many small coins at once. Gather your small coins with the button below, then send again.";
  if (/below the floor|dust/i.test(m))
    return "The minimum amount is 0.0001 Q21.";
  if (/FeeRateTooLow|fee rate|fee too low/i.test(m))
    return "The fee is too low. In “Fee setting (advanced)”, put 3 or 4, then Recalculate the fee.";
  if (/failed to fetch|networkerror|load failed/i.test(m))
    return "Could not reach the node. Is the wallet still running?";
  return null;
}

// Adds an "additional recipient" row. The template is static — no data is
// interpolated into it — to stay out of reach of any injection: the fields
// start empty, and the user fills them in afterwards.
document.getElementById("add-recipient-button").addEventListener("click", () => {
  const zone = document.getElementById("extra-recipients");
  const row = document.createElement("div");
  row.className = "extra-recipient";
  row.style.marginTop = ".6rem";
  row.innerHTML =
    '<label>Address of another recipient</label>'
  + '<input type="text" class="extra-address" placeholder="tq21…" spellcheck="false" autocomplete="off">'
  + '<label>Amount (Q21)</label>'
  + '<input type="text" class="extra-amount" placeholder="0.00000000" inputmode="decimal" spellcheck="false" autocomplete="off">'
  + '<div class="buttons"><button type="button" class="secondary extra-remove">Remove</button></div>';
  zone.appendChild(row);
  row.querySelector(".extra-remove").addEventListener("click", () => row.remove());
});

document.getElementById("send-form").addEventListener("submit", async ev => {
  ev.preventDefault();
  const ticket = holdRound;
  document.getElementById("send-result").innerHTML = "";

  const refuse = m => {
    document.getElementById("send-result").innerHTML =
      `<div class="warn"><h3>Payment not prepared</h3><p>${esc(m)}</p></div>`;
  };

  // The main recipient, then any added recipients. A single validation path
  // for all of them: each amount is an integer number of units.
  const destinations = [];
  const a0 = document.getElementById("address-field").value.trim();
  const m0 = unitsFromQ21(document.getElementById("amount-field").value);
  if (!a0) return refuse("No recipient address.");
  if (m0 === null) return refuse("Invalid amount. Expected a number in Q21, with at most eight decimal places.");
  if (m0 <= 0n) return refuse("The amount must be greater than zero.");
  if (m0 < 10000n) return refuse("The minimum amount is 0.0001 Q21.");
  destinations.push({address: a0, amount: m0});

  for (const row of document.querySelectorAll("#extra-recipients .extra-recipient")) {
    const a = row.querySelector(".extra-address").value.trim();
    const mm = unitsFromQ21(row.querySelector(".extra-amount").value);
    if (!a) return refuse("An additional recipient has no address. Remove the row or fill it in.");
    if (mm === null) return refuse("An additional amount is invalid. Expected a number in Q21.");
    if (mm <= 0n) return refuse("Each amount must be greater than zero.");
    if (mm < 10000n) return refuse("Each amount must be at least 0.0001 Q21.");
    destinations.push({address: a, amount: mm});
  }

  // The network is full: the estimate left the fee field empty rather than
  // pay on its own what the network asks. The fee is asked again; if the
  // network is still full, the payment can be kept and leave later, in the
  // dialog the simple mode opens, if the holder says yes. A fee typed by hand
  // takes the usual way.
  if (document.getElementById("fee-field").value.trim() === "" && feeAboveCap){
    await estimateFee();
    if (feeAboveCap){
      let sendable;
      try{
        sendable = sendableOf(await call("getbalance"));
      }catch(e){
        return refuse("Could not read the balance again; payment stopped: " + e.message);
      }
      let asked = 0n;
      for (const d of destinations) asked += d.amount;
      if (asked > sendable){
        return refuse("Insufficient funds: " + q21FromUnits(asked) +
                     " Q21 requested, " + q21FromUnits(sendable) + " Q21 spendable.");
      }
      const chosen = document.getElementById("priority-field").value;
      await holdOffer({
        destinations: destinations.map(d => ({address: d.address, units: d.amount})),
        priority: ["economy", "normal", "fast"].includes(chosen) ? chosen : "normal",
        out: document.getElementById("send-result"), mode: "full",
        refusal: "The network is full: getting in now costs more than the wallet pays on its own. Wait a few blocks, or type a fee yourself.",
        title: "Payment not prepared", kept: fullHoldKept, opener: document.getElementById("review-button"),
        round: ticket});
      return;
    }
  }

  const fee = unitsFromQ21(document.getElementById("fee-field").value);
  if (fee === null) return refuse("Invalid fee. Expected a number in Q21, with at most eight decimal places.");
  if (fee < 0n) return refuse("The fee cannot be negative.");

  let sum = 0n;
  for (const d of destinations) sum += d.amount;
  const total = sum + fee;

  // The balance is read again now, not when the page was loaded: a block may
  // have arrived in between.
  let spendable = null;
  try{
    spendable = sendableOf(await call("getbalance"));
  }catch(e){
    return refuse("Could not read the balance again; payment stopped: " + e.message);
  }
  if (total > spendable){
    return refuse("Insufficient funds: " + q21FromUnits(total) +
                 " Q21 requested, " + q21FromUnits(spendable) + " Q21 spendable.");
  }

  const recapRows = destinations.map(d =>
      (bookName(d.address) !== null
        ? `<div class="l"><span class="k">Contact</span><span class="v" translate="no">${esc(bookName(d.address))}</span></div>`
          + (bookTwin(d.address) ? `<div class="l warn-line"><span class="k">⚠</span><span class="v">This name looks like another contact's. Check the address character by character.</span></div>` : "")
          : "")
    // The address in groups of 8, as on Receive, so it can be compared group
    // by group; and a stranger flagged: a program can swap a copied address
    // for one that starts and ends the same (campaign 14, T5-6).
    + `<div class="l"><span class="k">Recipient</span><span class="v chunks" translate="no">${html(chunks(d.address, 8).map(g => `<span class="chunk">${esc(g)}</span>`).join(" "))}</span></div>`
    + (bookName(d.address) === null
        ? `<div class="l warn-line"><span class="k">⚠</span><span class="v">Not in your contacts. Compare the whole address with the person, group by group: a program can replace a copied address with one that starts and ends the same.</span></div>`
        : "")
    + `<div class="l"><span class="k">Amount</span><span class="v">${esc(q21FromUnits(d.amount))} Q21</span></div>`
    ).join("");
  document.getElementById("recap").innerHTML = recapRows
    + `<div class="l"><span class="k">Fee</span><span class="v">${esc(q21FromUnits(fee))} Q21</span></div>`
    + `<div class="l total"><span class="k">Total debited</span><span class="v">${esc(q21FromUnits(total))} Q21</span></div>`
    + `<div class="l"><span class="k">Balance after</span><span class="v">${esc(q21FromUnits(spendable - total))} Q21</span></div>`;

  // A single recipient keeps the original form — and the sendtoaddress path
  // that goes with it; several carry the list, sent by sendmany.
  if (destinations.length === 1) {
    preparedSend = {address: a0, amount: m0, fee: fee};
  } else {
    preparedSend = {destinations: destinations, fee: fee};
  }
  document.getElementById("send-form").hidden = true;
  document.getElementById("confirmation").hidden = false;
});

document.getElementById("cancel-button").addEventListener("click", () => {
  preparedSend = null;
  document.getElementById("confirmation").hidden = true;
  document.getElementById("send-form").hidden = false;
});

document.getElementById("send-button").addEventListener("click", async () => {
  if (!preparedSend) return;
  const ticket = holdRound;
  const b = document.getElementById("send-button");
  b.disabled = true;
  b.textContent = "Sending…";
  const p = preparedSend;
  // The integers go out as digits, without going through a `Number`: it is
  // the only way to be certain that the amount sent is the one that was shown
  // on the confirmation screen. One recipient takes sendtoaddress; several
  // take sendmany, with the same rigor on each amount.
  let method, params;
  if (p.destinations) {
    const items = p.destinations.map(d =>
      '{"address":' + JSON.stringify(d.address) + ',"units":' + d.amount.toString() + '}'
    ).join(",");
    method = "sendmany";
    params = '{"destinations":[' + items + '],"fee":' + p.fee.toString() +
             ',"max_fee":' + p.fee.toString() + '}';
  } else {
    method = "sendtoaddress";
    params = '{"address":' + JSON.stringify(p.address) +
             ',"units":' + p.amount.toString() +
             ',"fee":' + p.fee.toString() +
             ',"max_fee":' + p.fee.toString() + '}';
  }
  // The fee confirmed is the most the node may take: change too small to
  // keep, which would otherwise go to the fee on top, is refused instead.
  try{
    const r = await call(method, params);
    preparedSend = null;
    document.getElementById("confirmation").hidden = true;
    document.getElementById("send-form").hidden = false;
    document.getElementById("amount-field").value = "";
    document.getElementById("address-field").value = "";
    document.getElementById("extra-recipients").innerHTML = "";
    document.getElementById("send-result").innerHTML = `
      <div class="note">
        <h3>✓ Payment sent!</h3>
        <p>
          It will be confirmed in about 2 minutes, at the next block. You will
          see it in Activity.
        </p>
        <p>
          <a class="flat" href="/#/tx/${esc(r.txid)}" target="_blank" rel="noopener">Follow
          this transaction in the explorer</a>
        </p>
        <p class="help">Reference: <span class="clip">${esc(r.txid)}</span> —
        ${esc(r.transaction.size_bytes)} bytes.</p>
        ${html(offerToKeep(p.address))}
      </div>`;
    refresh();
    // --- Then the user is taken to see their transaction.
    //
    // A confirmation written on the send screen left the doubt intact: the
    // balance had dropped, and the Activity tab — the only place where one
    // checks that a payment exists — stayed empty until the next block. So the
    // user is taken there, where the row is now already present, marked
    // "pending". Seeing beats reading that one could have seen.
    //
    // The delay leaves time to read the green card before the screen changes:
    // switching within the second would feel like a jumping screen.
    // Except when the page offers to keep a new address in My contacts:
    // the button would leave with the screen.
    if (!offerToKeep(p.address)) setTimeout(() => show("activity"), 1200);
  }catch(e){
    // The network is full: the payment can be kept and leave later, if the
    // holder says yes, in the dialog the simple mode uses too. Any other
    // refusal stays a refusal.
    if (holdWanted(e.message)){
      preparedSend = null;
      document.getElementById("confirmation").hidden = true;
      document.getElementById("send-form").hidden = false;
      const chosen = document.getElementById("priority-field").value;
      await holdOffer({
        destinations: p.destinations
          ? p.destinations.map(d => ({address: d.address, units: d.amount}))
          : [{address: p.address, units: p.amount}],
        priority: ["economy", "normal", "fast"].includes(chosen) ? chosen : "normal",
        out: document.getElementById("send-result"), mode: "full", refusal: e.message,
        title: "Payment rejected", kept: fullHoldKept, round: ticket});
      return;
    }
    const plain = sendProblem(e.message);
    // Too many small coins for one transaction: the remedy is one click
    // away, not an RPC call nobody using this page can make (0.4.9).
    const gather = /consolidate/i.test(e.message) ? gatherOffer() : "";
    document.getElementById("confirmation").hidden = true;
    document.getElementById("send-form").hidden = false;
    document.getElementById("send-result").innerHTML =
      `<div class="warn"><h3>Payment rejected</h3><p>${esc(plain || e.message)}</p>
       <p>No funds have moved.</p>${html(gather)}
       ${html(plain ? `<p class="help">${esc("Technical detail: " + e.message)}</p>` : "")}</div>`;
  }finally{
    b.disabled = false;
    b.textContent = "Send now";
  }
});

// A payment kept waiting is no longer a payment to prepare: the form is
// emptied, as after a send.
function fullHoldKept(){
  document.getElementById("amount-field").value = "";
  document.getElementById("address-field").value = "";
  document.getElementById("extra-recipients").innerHTML = "";
}

// Gathering small coins: what it gathers and its fee first, then the
// confirmation; the fee shown is the most the node may take.
let preparedGather = null;

document.addEventListener("click", async (ev) => {
  const ask = ev.target && ev.target.closest ? ev.target.closest("#gather-button") : null;
  if (ask){
    ask.disabled = true;
    try{
      const r = await call("consolidate", '{"preview":true}');
      preparedGather = {fee: unitsOf(r.fee)};
      document.getElementById("send-result").innerHTML = `
        <div class="note">
          <h3>Gather my small coins</h3>
          <div class="recap">
            <div class="l"><span class="k">Coins gathered</span><span class="v">${esc(String(r.coins_gathered))}</span></div>
            <div class="l"><span class="k">Network fee</span><span class="v">${esc(r.fee.q21)} Q21</span></div>
            <div class="l"><span class="k">Back to you, in one coin</span><span class="v">${esc(r.amount.q21)} Q21</span></div>
          </div>
          <div class="buttons">
            <button type="button" class="action" id="gather-confirm">Gather them</button>
          </div>
        </div>`;
    }catch(e){
      ask.disabled = false;
      showError("The coins could not be gathered: " + e.message);
    }
    return;
  }
  const b = ev.target && ev.target.closest ? ev.target.closest("#gather-confirm") : null;
  if (!b || !preparedGather) return;
  const p = preparedGather;
  preparedGather = null;
  b.disabled = true;
  b.textContent = "Gathering…";
  try{
    const r = await call("consolidate", '{"max_fee":' + p.fee.toString() + '}');
    document.getElementById("send-result").innerHTML = `
      <div class="note">
        <h3>✓ ${esc(String(r.coins_gathered))} coins gathered into one</h3>
        <p>Wait for the next block — about two minutes — then send your payment again.</p>
        <p class="help">Fee: ${esc(r.fee.q21)} Q21.</p>
      </div>`;
    refresh();
  }catch(e){
    showError("The coins could not be gathered: " + e.message);
    document.getElementById("send-result").innerHTML = "";
  }
});

// ---------------------------------------------------------------------------
// History
// ---------------------------------------------------------------------------

// The "sent" cell of a row.
//
// The node only carries `net_out` on a send: elsewhere there is nothing to
// show, and a zero would read as a measurement. When the coin spent predates
// the window examined, `amount_out_known` is false: the amount is then a
// floor, shown preceded by "≥" and not as a fact. The amount comes from
// `q21`, a string already formatted by the node — no arithmetic here, hence
// no float.
function outCell(m){
  if (!m.net_out) return raw(`<span class="empty">—</span>`);
  if (m.amount_out_known === false){
    return raw(`<span class="floor">${esc("≥ " + m.net_out.q21)}</span>`);
  }
  return m.net_out.q21;
}

// What needs saying under the table, and only when there is reason to say it.
function columnNotes(h){
  let t = h.movements.length
    ? `<p class="help">Confirmations: the number of blocks added since the payment. From 1, it is confirmed.</p>` : "";
  if (h.movements.some(m => m.kind === "send")){
    t += `<div class="note"><h3>Change, in grey</h3>
      <p>A payment almost never spends a coin of the exact size: the wallet
      spends a bigger one, and the difference comes back to it as change,
      like a bill handed back. On a payment, the grey amount under Received
      is that change: your own money coming back, not money received. Sent
      is what actually left the wallet, fee included.</p></div>`;
  }
  if (h.amounts_out_all_resolved === false){
    t += `<div class="warn"><h3>Amounts sent incomplete</h3>
      <p>For at least one payment, the coin spent predates the window
      examined: its value was not found, so the amount sent cannot be
      established. These amounts are shown preceded by “≥” — a minimum,
      not a fact.</p></div>`;
  }
  return t;
}

// The "received" cell of a row. On a payment, what comes back is change —
// the wallet's own money handed back, not a receipt — and it reads so: in
// grey, without a plus sign.
function receivedCell(m){
  if (!(BigInt(m.received.units) > 0n)) return "—";
  if (m.net_out) return raw(`<span class="change">${esc(m.received.q21)}<br>change back</span>`);
  return "+ " + m.received.q21;
}

// A reference as a line can hold it: its beginning and its end. The whole
// hash stays in the copy button and in the tooltip.
function shortRef(h){
  const t = String(h);
  return t.length > 20 ? t.slice(0, 10) + "…" + t.slice(-6) : t;
}

// The kind of a movement as the node reports it, and the word this page shows
// for it. The translation tables then turn that word into the reader's
// language, as for any other text of the page.
const KIND_LABELS = {mining: "mining", send: "outgoing", receive: "incoming"};

// The icon of a movement: three hard-coded drawings, chosen by the kind the
// node announces. An unknown kind falls back on the receiving arrow — a wrong
// drawing would be worse than a generic one.
function kindIcon(m){
  const g = String(m.kind);
  if (g === "mining"){
    return raw('<span class="dir mine"><svg viewBox="0 0 24 24" aria-hidden="true">' +
      '<path d="M13 2L4 14h6l-1 8 9-12h-6z"></path></svg></span>');
  }
  if (m.net_out){
    return raw('<span class="dir out"><svg viewBox="0 0 24 24" aria-hidden="true">' +
      '<path d="M12 20V7"></path><path d="M6 12l6-6 6 6"></path></svg></span>');
  }
  return raw('<span class="dir in"><svg viewBox="0 0 24 24" aria-hidden="true">' +
    '<path d="M12 4v13"></path><path d="M6 12l6 6 6-6"></path></svg></span>');
}

// The small spinning disc, for what has left but is not yet written in a
// block.
//
// A still badge saying "pending" reads as a frozen state; motion says "it is
// working". That is the difference between waiting and worrying. The
// animation is pure CSS, with no image or script: nothing to load, and it
// stops by itself when the row switches to confirmed.
function spinner(){
  return raw('<span class="spin-dot" aria-hidden="true"></span>');
}

// --- The reference is copied, not retyped by hand.
//
// It used to be cut at twenty characters followed by an ellipsis. To read it,
// that was enough; to **carry** it into the explorer's search, forty-four were
// missing, and nothing said so. A reference that cannot be carried away is
// useless.
//
// The listener is attached once on the table body, not on each button: the
// rows are rebuilt on each refresh, and listeners attached row by row would
// pile up on every round.
for (const zone of ["movements", "chain-tiles"]){
  document.getElementById(zone).addEventListener("click", ev => {
    const b = ev.target.closest("button.copy[data-ref]");
    if (b) copyText(b.dataset.ref, b);
  });
}

// --- The activity refreshes itself, and can be filtered.
//
// Two gaps reported in use. A transaction received showed up as "pending" and
// **stayed there**: one had to switch tabs and come back to see it
// confirmed. And with a few dozen mining rewards, the day's only transfer got
// lost in the middle.
//
// The refresh is deliberately slower than the balance's: each call makes the
// node read blocks again, and the activity does not need to be accurate to
// the second. Ten seconds are enough for a confirmation to appear "on its
// own", which is the only thing asked.
let activityFilter = "all";
let activityLoading = false;

// What is asked of the node: the filter goes with the request, so that the
// limit counts rows of the chosen kind. In 0.4.1 the page filtered the last
// hundred rows itself, and a mining wallet's transfers never made it into
// them. Only the four known values can leave this page.
//
// "Show more" raises the limit by a hundred rows, up to what the node serves
// in one answer. The refresh keeps the limit chosen: rows already read do not
// vanish ten seconds later.
const ACTIVITY_STEP = 100;
const ACTIVITY_MAX = 2000;
let activityLimit = ACTIVITY_STEP;

function activityQuery(){
  const kind = ["send", "receive", "mining"].includes(activityFilter) ? activityFilter : "all";
  const limit = String(Math.min(Math.max(Number(activityLimit) || ACTIVITY_STEP, 1), ACTIVITY_MAX));
  return kind === "all" ? '{"limit":' + limit + '}' : '{"limit":' + limit + ',"kind":"' + kind + '"}';
}

function matchesFilter(m){
  if (activityFilter === "all") return true;
  return String(m.kind) === activityFilter;
}

let activityRound = 0;

async function loadActivity(chosen){
  // Two overlapping refreshes would read the chain twice for nothing. A
  // filter just clicked does not wait for the round before it: each round is
  // numbered, and only the newest one is shown.
  if (activityLoading && !chosen) return;
  activityLoading = true;
  const round = ++activityRound;
  const tbody = document.getElementById("movements");
  const zone = document.getElementById("activity-note");
  const below = document.getElementById("columns-note");
  try{
    // Both calls go out together: the history, and the protocol constants
    // that turn a wait in blocks into a duration.
    const [h, chainInfo] = await Promise.all([
      call("listtransactions", activityQuery()),
      call("getinfo")
    ]);
    if (round !== activityRound) return;
    const maturity = Number(chainInfo.coinbase_maturity) || 200;
    // A truncated history that does not say so suggests missing funds. The
    // node says how far it looked; we repeat it.
    // A block of the chain whose body is unreadable is not the same thing as
    // a history truncated by the search window: the first is an incident, the
    // second a setting. Confusing them made someone believe a transfer had
    // vanished; we tell them apart, and say what to do.
    const unreadable = Number(h.unreadable_blocks) || 0;
    zone.innerHTML = unreadable > 0
      ? `<div class="warn"><h3>${esc(String(unreadable))} unreadable block(s) — history incomplete</h3>
         <p>${esc(h.note)}</p>
         <p><strong>Your funds are not lost</strong>: the balance is still correct.
         Close and reopen the wallet: it will request these blocks from the network again.</p></div>`
      : h.complete_history
      ? `<div class="note"><h3>Full history</h3><p>${esc(h.note)}</p></div>`
      : `<div class="warn"><h3>Partial history</h3><p>${esc(h.note)}</p>
         <p>Only recent movements are shown. Older ones are not lost: they are in your balance.</p>
         <p class="help">Searched from block ${esc(h.scanned_from_height)} to ${esc(h.height)}.</p></div>`;
    below.innerHTML = columnNotes(h);

    // The node filters before its limit (since 0.4.2): what is shown here
    // is already the right kind, and an empty answer means there is none.
    const shown = h.movements.filter(matchesFilter);
    // A full page means there may be more: the button offers them.
    document.getElementById("activity-more-zone").hidden =
      h.movements.length < activityLimit || activityLimit >= ACTIVITY_MAX;
    if (!shown.length){
      tbody.innerHTML = activityFilter !== "all"
        ? `<tr><td colspan="7">No movement of this type in the history searched.</td></tr>`
        : `<tr><td colspan="7">Nothing yet. Your first
        movements will appear here — receive Q21 from the Receive tab,
        or find a block from the Mine tab.</td></tr>`;
      return;
    }
    tbody.innerHTML = shown.map(m => {
      // Three states, three marks. "pending" wins over "immature": a
      // transaction that is in no block has no maturity to discuss yet.
      // An immature reward now says **how long** until it can be used.
      // "Immature" alone is a state, not information: it leaves untouched the
      // question one asks on reading it.
      let mark;
      if (m.pending){
        mark = ` <span class="badge pending">${render(spinner())} pending</span>`;
      } else if (!m.mature){
        // Neither `Number()` nor any conversion: these two fields are counting
        // integers returned by the node, never amounts. The rule "no float on
        // an amount" stays whole, and the test that guards it forbids any
        // numeric conversion on a movement field, on principle — we do not
        // work around it, we do not need to.
        // The node says at which block this reward matures, under the rule
        // it was created under (0.6.0); the one constant is only a fallback.
        const matureAt = m.mature_at !== undefined && m.mature_at !== null ? m.mature_at : m.height + maturity;
        // Blocks still to wait = matureAt − tip, and tip = height + confirmations
        // − 1 (the creating block is the first confirmation). Without the + 1
        // the last immature block read "available in 0 blocks" while one still
        // remained (campaign 13, supply).
        const left = matureAt - m.height - m.confirmations + 1;
        mark = ` <span class="badge pending" title="usable at block ${esc(String(matureAt))}">`
               + `available in ${esc(blocksDuration(left > 0 ? left : 0, chainInfo))}</span>`;
      } else {
        mark = "";
      }
      // A payment of ours still waiting can be sped up: its change pays for
      // it (0.6.6, bumpfee). The node says whether there is anything to
      // spend; the page only offers.
      if (m.pending && m.kind === "send" && /^[0-9a-f]{64}$/.test(String(m.txid))){
        mark += ` <button type="button" class="flat" data-bump="${esc(m.txid)}">Accelerate</button>`;
      }
      // The icon says the direction before the word is read; the color of the
      // amount repeats it. The three drawings are hard-coded, the kind picks
      // one.
      const gotSome = BigInt(m.received.units) > 0n && !m.net_out;
      return `
      <tr>
        <td>${render(kindIcon(m))} ${esc(m.purpose === "name" ? "name registration" : m.purpose === "identity" ? "to my identity address" : (KIND_LABELS[m.kind] || m.kind))}</td>
        <td${html(gotSome ? ' class="plus"' : '')}>${render(receivedCell(m))}</td>
        <td${html(m.net_out ? ' class="minus"' : '')}>${render(outCell(m))}</td>
        <td class="conf">${esc(m.confirmations)}${html(mark)}</td>
        <td>${esc(m.pending ? "—" : m.height)}</td>
        <td class="when">${esc(date(m.timestamp))}</td>
        <td class="ref"><span class="short" title="${esc(m.txid)}">${esc(shortRef(m.txid))}</span>
          <button type="button" class="flat copy" data-ref="${esc(m.txid)}">copy</button></td>
      </tr>`;
    }).join("");
  }catch(e){
    if (round !== activityRound) return;
    zone.innerHTML = `<div class="warn"><h3>History unavailable</h3><p>${esc(e.message)}</p></div>`;
    tbody.innerHTML = "";
    below.innerHTML = "";
  }finally{
    if (round === activityRound) activityLoading = false;
  }
}

// Accelerating a pending payment: the extra fee first, nothing signed; then
// the confirmation, which sends that fee as the most the node may take.
let preparedBump = null;

document.addEventListener("click", async (ev) => {
  const zone = document.getElementById("bump-zone");
  const closest = sel => ev.target && ev.target.closest ? ev.target.closest(sel) : null;
  const failed = e => {
    zone.innerHTML = `<div class="warn"><h3>This payment could not be accelerated</h3><p>${esc(e.message)}</p></div>`;
  };
  const ask = closest("[data-bump]");
  if (ask){
    const txid = String(ask.dataset.bump);
    if (!/^[0-9a-f]{64}$/.test(txid)) return;
    ask.disabled = true;
    try{
      const r = await call("bumpfee", '{"txid":"' + txid + '","preview":true}');
      preparedBump = {txid: txid, fee: unitsOf(r.fee)};
      zone.innerHTML = `
        <div class="note">
          <h3>Accelerate this payment</h3>
          <p>A new transaction from your wallet to itself spends the change of this payment and pays for both: miners take them together, in one of the next blocks.</p>
          <div class="recap">
            <div class="l"><span class="k">Extra fee</span><span class="v">${esc(r.fee.q21)} Q21</span></div>
          </div>
          <div class="buttons">
            <button type="button" class="secondary" id="bump-cancel">Back</button>
            <button type="button" class="action" id="bump-confirm">Accelerate</button>
          </div>
        </div>`;
      zone.scrollIntoView({block: "start"});
    }catch(e){
      ask.disabled = false;
      failed(e);
    }
    return;
  }
  if (closest("#bump-cancel")){
    preparedBump = null;
    zone.innerHTML = "";
    return;
  }
  const b = closest("#bump-confirm");
  if (!b || !preparedBump) return;
  const p = preparedBump;
  preparedBump = null;
  b.disabled = true;
  b.textContent = "Accelerating…";
  try{
    const r = await call("bumpfee", '{"txid":"' + p.txid + '","max_fee":' + p.fee.toString() + '}');
    zone.innerHTML = `
      <div class="note">
        <h3>✓ Payment accelerated</h3>
        <p>Both should be confirmed in one of the next blocks.</p>
        <p class="help">Fee: ${esc(r.fee.q21)} Q21.</p>
      </div>`;
    refresh();
    loadActivity();
  }catch(e){
    failed(e);
  }
});

// A single listener for the four buttons. The node filters: the list of the
// filter before leaves the screen at once, so that a click is always seen.
document.getElementById("activity-filters").addEventListener("click", ev => {
  const b = ev.target.closest("button[data-filter]");
  if (!b) return;
  activityFilter = b.dataset.filter;
  activityLimit = ACTIVITY_STEP;
  for (const other of document.querySelectorAll("#activity-filters button")){
    other.classList.toggle("active", other === b);
  }
  document.getElementById("movements").innerHTML = `<tr><td colspan="7">Loading…</td></tr>`;
  document.getElementById("columns-note").innerHTML = "";
  document.getElementById("activity-more-zone").hidden = true;
  loadActivity(true);
});

document.getElementById("activity-more-button").addEventListener("click", () => {
  activityLimit = Math.min(activityLimit + ACTIVITY_STEP, ACTIVITY_MAX);
  loadActivity(true);
});

// As long as the screen is visible, it keeps itself up to date. Hidden, it
// costs nothing: a wallet left open on the balance must not make the node
// read the chain again.
setInterval(() => {
  if (!document.getElementById("view-activity").hidden) loadActivity();
}, 10000);

// ---------------------------------------------------------------------------
// Information
// ---------------------------------------------------------------------------

async function loadInfo(){
  try{
    const [w, info, commit] = await Promise.all([
      call("getwalletinfo"), call("getinfo"), call("getutxocommitment")
    ]);
    document.getElementById("info-tiles").innerHTML =
      tile("Program version", "q21 " + info.version,
            "the one you are running — compare it with the version announced in the release") +
      tile("Signature scheme", w.scheme, "resistant to quantum computers — see below") +
      tile("Network", w.network);

    document.getElementById("chain-tiles").innerHTML =
      tile("Blocks verified", info.height) +
      // Same reason as in the history: a truncated hash cannot be carried
      // into the explorer's search.
      tile("Latest block", raw(
        `<span class="full">${esc(info.tip)}</span>` +
        `<button type="button" class="flat copy" data-ref="${esc(info.tip)}">copy</button>`)) +
      tile("Q21 issued to date", esc(info.issued.q21) + " Q21") +
      tile("Unspent outputs", info.utxo_total, "across the whole chain, all holders combined") +
      // The state commitment: two nodes at the same height carry it
      // identical. It is given in full, with a copy button, so that it can be
      // compared with the explorer's — that is its whole purpose.
      tile("State commitment", raw(
        `<span class="full">${esc(commit.commitment)}</span>` +
        `<button type="button" class="flat copy" data-ref="${esc(commit.commitment)}">copy</button>`),
        "a unique fingerprint of all the money in existence: two nodes at the same height show the same value — your proof that you are on the real chain, without trusting anyone");
  }catch(e){
    showError("Information unavailable: " + e.message);
  }
}

// ---------------------------------------------------------------------------
// Closing the wallet
//
// The only way to stop it used to be Ctrl-C in the black window. On Windows,
// the command interpreter then asks its own question — "Terminate batch job
// (Y/N)?" — and both answers close the window. The first user read it as a
// crash. An application closes with a button; this one asks the node to shut
// down cleanly.
//
// Two clicks, not one: stopping the wallet while looking at the balance is not
// serious, but doing it by mistake in the middle of an unconfirmed payment
// forces a restart. The confirmation costs a second and withdraws itself after
// five.
// ---------------------------------------------------------------------------

// The link to the explorer carries no token at all. The explorer is served by
// the same node on the same port - the same origin - and reads the token this
// page stored. Until 0.4.1 the link put the session token in the fragment; the
// explorer took it for a launch token, the exchange failed, and the page asked
// for a token the user had never seen.

// --- Checking the backup code against this wallet.
//
// The one place where this page handles a secret once the wallet is open.
// Until 0.6.2 the field held the code in clear, and a code that did not read
// was told where one character was wrong and which one fit: part of the
// secret on screen, and help for whoever holds an almost complete code. Now:
//
// - the code lives in `backupCode` only. The field shows a mask of it — the
//   prefix, the next four characters and the last four, dots elsewhere — and
//   never receives the code itself. Each edit is read back from the mask at
//   the caret, one shown character for one character of the code. A
//   character once shown as a dot stays a dot: erasing from the end no
//   longer brings the hidden part back into view one character at a time;
// - it is typed from the sheet: pasting and dropping are refused, and
//   nothing can be copied or cut out of the field;
// - it is forgotten as soon as the request is built, after two minutes
//   without a keystroke, when the tab changes, when the section is folded
//   and when the page is hidden or left;
// - the node answers yes or no, five times a minute at most; the answer
//   goes away after thirty seconds.
const BACKUP_PREFIXES = ["tq21seed1", "rq21seed1", "q21seed1"];
const BACKUP_IDLE_MS = 120000;
const BACKUP_RESULT_MS = 30000;
let backupCode = "";
// For each character of the code: whether it was never shown as a dot.
let backupClear = [];
let backupShown = "";
let backupIdleTimer = null;
let backupResultTimer = null;

// What the field shows of a code: the network prefix as far as it is typed,
// the four characters after it and the last four, each only if it was
// never shown as a dot (`clear`); a dot for each of the others, so that a
// position in the field is a position in the code.
function backupMask(code, clear){
  const low = code.toLowerCase();
  let head = 0;
  for (const p of BACKUP_PREFIXES){
    let n = 0;
    while (n < p.length && n < low.length && low[n] === p[n]) n++;
    head = Math.max(head, n);
  }
  head += 4;
  let shown = "";
  for (let i = 0; i < code.length; i++){
    shown += (clear[i] && (i < head || i >= code.length - 4)) ? code[i] : "•";
  }
  return shown;
}

function paintBackupField(caret){
  const field = document.getElementById("backup-field");
  field.value = backupMask(backupCode, backupClear);
  backupShown = field.value;
  backupClear = backupClear.map((clear, i) => clear && backupShown[i] !== "•");
  if (document.activeElement === field) field.setSelectionRange(caret, caret);
}

function forgetBackupCode(){
  backupCode = "";
  backupClear = [];
  backupShown = "";
  clearTimeout(backupIdleTimer);
  backupIdleTimer = null;
  document.getElementById("backup-field").value = "";
}

// Every message of the check goes away after thirty seconds.
function backupSay(html){
  const out = document.getElementById("backup-result");
  out.innerHTML = html;
  clearTimeout(backupResultTimer);
  backupResultTimer = html ? setTimeout(() => { out.innerHTML = ""; }, BACKUP_RESULT_MS) : null;
}

function backupKeystroke(){
  clearTimeout(backupIdleTimer);
  backupIdleTimer = setTimeout(() => {
    if (!backupCode) return;
    forgetBackupCode();
    backupSay(`<p class="help">Erased after two minutes without typing.</p>`);
  }, BACKUP_IDLE_MS);
}

function refuseBackupPaste(ev){
  ev.preventDefault();
  backupSay(`<div class="warn"><p>Type the code from your sheet: pasting is not accepted here.</p></div>`);
}

// The field changed: what changed is found between the mask shown before and
// the text now in the field, the end of it at the caret. The characters
// typed there go into the code; the dots and the spaces never do.
function backupEdited(){
  const field = document.getElementById("backup-field");
  const now = field.value;
  const old = backupShown;
  const caret = field.selectionStart === null ? now.length : field.selectionStart;
  const tail = Math.min(now.length - caret, old.length);
  const most = Math.min(caret, old.length - tail);
  let head = 0;
  while (head < most && old[head] === now[head]) head++;
  const typed = now.slice(head, caret).replace(/[\s\u200B\u200C\u200D\uFEFF\u00AD\u2022]/g, "");
  backupCode = backupCode.slice(0, head) + typed + backupCode.slice(old.length - tail);
  backupClear = backupClear.slice(0, head).concat(
    new Array(typed.length).fill(true), backupClear.slice(old.length - tail));
  paintBackupField(head + typed.length);
  backupKeystroke();
}

(function(){
  const field = document.getElementById("backup-field");
  field.addEventListener("paste", refuseBackupPaste);
  field.addEventListener("drop", refuseBackupPaste);
  for (const name of ["copy", "cut", "dragstart"]){
    field.addEventListener(name, ev => ev.preventDefault());
  }
  field.addEventListener("beforeinput", ev => {
    const kind = String(ev.inputType || "");
    if (/^insertFrom(Paste|Drop)/.test(kind)) refuseBackupPaste(ev);
    else if (/^(insertFromYank|insertReplacementText|history|deleteByCut|deleteByDrag)/.test(kind)) ev.preventDefault();
  });
  field.addEventListener("input", ev => {
    const kind = String(ev.inputType || "");
    // Should a browser paste all the same: the mask comes back, the code
    // stays as it was.
    if (/^insertFrom(Paste|Drop)/.test(kind)){
      field.value = backupShown;
      refuseBackupPaste(ev);
      return;
    }
    // A keyboard that composes words: read once the word is done.
    if (ev.isComposing) return;
    backupEdited();
  });
  field.addEventListener("compositionend", backupEdited);
  field.addEventListener("keydown", backupKeystroke);
  document.getElementById("backup-check").addEventListener("toggle", ev => {
    if (!ev.target.open){
      forgetBackupCode();
      backupSay("");
    }
  });
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) forgetBackupCode();
  });
  window.addEventListener("pagehide", forgetBackupCode);
})();

document.getElementById("backup-form").addEventListener("submit", async ev => {
  ev.preventDefault();
  let code = backupCode;
  forgetBackupCode();
  if (!code){
    backupSay(`<p class="help">Type the code from your sheet.</p>`);
    return;
  }
  const body = '{"code":' + JSON.stringify(code) + '}';
  code = "";
  const b = document.getElementById("backup-button");
  b.disabled = true;
  try{
    const r = await call("checkbackup", body);
    if (r && r.matches === true && String(r.status) === "matches"){
      backupSay(`<div class="note"><h3>✓ Your sheet is good!</h3><p>It gets this wallet back. Keep it somewhere safe, away from the computer.</p></div>`);
    } else {
      backupSay(`<div class="warn"><p>This code is not right.</p></div>`);
    }
  }catch(e){
    if (String(e.message).startsWith("too many attempts")){
      backupSay(`<div class="warn"><p>Too many attempts. Wait a minute.</p></div>`);
    } else {
      backupSay(`<div class="warn"><h3>Not checked</h3><p>${esc(e.message)}</p></div>`);
    }
  }finally{
    b.disabled = false;
  }
});

let heartbeat = setInterval(refresh, 6000);
let closeConfirmed = false;
let closeTimer = null;

function closeNote(text, cls){
  const n = document.getElementById("close-note");
  n.className = "help" + (cls ? " " + cls : "");
  n.textContent = text;
}

document.getElementById("close-button").addEventListener("click", async () => {
  const b = document.getElementById("close-button");
  if (!closeConfirmed){
    closeConfirmed = true;
    b.textContent = "Confirm shutdown";
    closeNote("Click again to stop the wallet.");
    if (closeTimer) clearTimeout(closeTimer);
    closeTimer = setTimeout(() => {
      closeConfirmed = false;
      b.textContent = "Close the wallet";
      closeNote("");
    }, 5000);
    return;
  }
  if (closeTimer) clearTimeout(closeTimer);
  b.disabled = true;
  b.textContent = "Shutting down…";
  closing = true;
  try{
    await call("stop");
  }catch(e){
    // The node may cut the connection before answering: that is precisely
    // what it was asked to do. So this is not presented as a failure — it is
    // presented as what it is, a shutdown in progress.
  }
  // Nothing left to query: without this, the page would show "Node
  // unreachable" three seconds after a successful shutdown.
  clearInterval(heartbeat);
  forgetToken();
  document.getElementById("error").hidden = true;
  b.textContent = "Wallet closed";
  closeNote(
    "The node has saved its state and stopped. You can close this tab; " +
    "the black window will close by itself.", "ok");
});

refresh();

// ---------------------------------------------------------------------------
// The pulse: network state and sync speed
// ---------------------------------------------------------------------------
//
// The receiving speed is computed here, not in the node: it is a derivative
// of two height measurements, and the browser already has two at hand.
// Asking the node to keep it would have added shared state to a program that
// handles funds, in order to display a figure.

let lastHeight = null, lastSample = 0, blockSpeed = 0;

function pulse(sync){
  const t = Date.now();
  if (lastHeight !== null && t > lastSample){
    const dh = Number(sync.height) - lastHeight;
    const dt = (t - lastSample) / 1000;
    // A moving average: without it the figure jumps at every round.
    if (dt > 0) blockSpeed = blockSpeed * 0.6 + (dh / dt) * 0.4;
  }
  lastHeight = Number(sync.height);
  lastSample = t;

  const gauge = document.getElementById("sync-gauge");
  const target = Number(sync.network_height) || 1;
  const share = Math.max(0, Math.min(100, (Number(sync.height) / target) * 100));
  gauge.style.width = (sync.synced ? 100 : share) + "%";

  // --- Three states, named, and in distinct colors.
  //
  // A colored dot alone cannot be read by everyone: about one man in twelve
  // has trouble telling green from red. So the word carries the state, the
  // color only repeats it — and the area is announced `aria-live`, so that a
  // screen reader reports going offline.
  const peers = Number(sync.peers);
  const state = peers === 0 ? "off" : (sync.synced ? "ok" : "sync");
  const box = document.getElementById("pulse");
  const dot = document.getElementById("sync-dot");
  const label = document.getElementById("pulse-state");
  const tx = document.getElementById("pulse-text");

  box.className = "push pulse " + state;
  dot.className = "dot " + (state === "ok" ? "green" : state === "sync" ? "orange" : "red");
  label.textContent = state === "ok" ? "Connected"
                    : state === "sync" ? "Syncing"
                    : "Offline";
  tx.textContent = state === "ok"
    ? "· " + peers + " computer(s) · block " + sync.height
    : state === "sync"
      ? "· " + sync.blocks_remaining + " block(s) left"
      : "· no computer reachable";

  // --- The pace is given in the unit in which it is felt.
  //
  // This tile used to announce "blocks received per second". On a healthy
  // chain, one block every two minutes makes 0.008 per second: so it showed
  // "0" permanently, and two users read it as their machine receiving
  // nothing when all was well. A figure that is always zero does not inform,
  // it worries.
  //
  // So the **cadence** is shown — one block every so many minutes —, which is
  // the quantity the protocol targets and which the eye compares at once.
  // Catching up keeps blocks per second: there, they come by the dozen and it
  // is indeed the useful unit.
  // Since 0.5.6 the tile says when the last block came, read in the chain
  // itself (see paintPace): right as soon as the page opens. While catching
  // up, blocks come by the dozen, and blocks per second is the useful unit.
  if (blockSpeed >= 1){
    const v = document.getElementById("sync-speed");
    const vn = document.getElementById("speed-note");
    if (v) v.textContent = blockSpeed.toFixed(1) + " blocks/s";
    if (vn) vn.textContent = "Catching up with the network";
  }
}

// --- The last block, in words anyone reads.
//
// The tile used to give the pace observed since the page was opened: with no
// block yet, it showed "—" and a sentence that worried more than it told. It
// now says how long ago the last block came, and how often blocks come, both
// read from the chain: the mean of the last blocks, given by the node.
function blockAge(seconds){
  if (!(seconds >= 60)) return "just now";
  if (seconds < 3600) return Math.floor(seconds / 60) + " min ago";
  if (seconds < 86400) return Math.floor(seconds / 3600) + " h ago";
  return Math.floor(seconds / 86400) + " day(s) ago";
}

function paintPace(state){
  if (blockSpeed >= 1) return;
  const v = document.getElementById("sync-speed");
  const vn = document.getElementById("speed-note");
  const tip = Number(state.tip_time);
  if (v) v.textContent = tip > 0 ? blockAge(Date.now() / 1000 - tip) : "—";
  const mean = Number(state.mean_block_seconds);
  const minutes = mean > 0 ? Math.max(1, Math.round(mean / 60)) : 2;
  if (vn) vn.textContent = minutes === 1
    ? "The last 10 blocks came about every minute"
    : "The last 10 blocks came about every " + minutes + " minutes";
}

// ---------------------------------------------------------------------------
// Mining
// ---------------------------------------------------------------------------
//
// The node holds the switch and the counters; this view only reads them and
// toggles them. The rate shown is the one the node measures over a one-second
// window — not an average since launch, which would take several minutes to
// reflect a stop.

const RATE_HISTORY = [];
let miningBusy = false, miningTimer = null;

function formatRate(n){
  n = Number(n) || 0;
  if (n >= 1000000) return (n / 1000000).toFixed(2) + " M";
  if (n >= 1000) return (n / 1000).toFixed(1) + " k";
  return String(Math.round(n));
}

function sparkline(values){
  const svg = document.getElementById("mining-sparkline");
  if (!svg) return;
  const L = 300, H = 52, n = values.length;
  if (n < 2){ svg.innerHTML = ""; return; }
  const max = Math.max.apply(null, values) || 1;
  let d = "";
  for (let i = 0; i < n; i++){
    const x = (i / (n - 1)) * L;
    const y = H - 3 - (values[i] / max) * (H - 8);
    d += (i ? " L " : "M ") + x.toFixed(1) + " " + y.toFixed(1);
  }
  const area = d + " L " + L + " " + H + " L 0 " + H + " Z";
  // Two paths built here, from numbers: nothing that comes from the node
  // enters this markup other than as a computed coordinate.
  svg.innerHTML = '<path class="area" d="' + area + '"></path><path d="' + d + '"></path>';
}

// Mining from a reachable node publishes where the blocks come from: the
// warning is shown in both tabs as long as the two are on together.
const EXPOSED_WARNING = "Your blocks leave from your internet address. Turn Tor on to mine discreetly.";
function paintExposure(id, exposed){
  const w = document.getElementById(id);
  if (!w) return;
  w.textContent = exposed ? EXPOSED_WARNING : "";
  w.hidden = !exposed;
}

function paintMining(state){
  const active = !!state.active;
  paintExposure("mining-warning", active && !!state.reachable && !state.tor);
  const b = document.getElementById("mining-switch");
  b.setAttribute("aria-pressed", active ? "true" : "false");
  b.disabled = !state.possible;
  b.setAttribute("aria-label", active ? "Turn mining off" : "Turn mining on");
  document.getElementById("mining-title").textContent = state.possible
    ? (active ? "Your machine is looking for a block" : "Your machine is not mining")
    : "This node cannot mine";
  document.getElementById("mining-sub").textContent = state.possible
    ? (active ? "It uses all available cores."
              : "Mining searches for the next block. It uses all CPU cores.")
    : "Mining requires a wallet: without one, the reward would go nowhere.";
  document.getElementById("mining-rate").textContent = formatRate(state.attempts_per_second);
  document.getElementById("mining-blocks").textContent = String(state.blocks_found);
  document.getElementById("mining-total").textContent = formatRate(state.total_attempts);
  document.getElementById("mining-earned").textContent =
    (state.earned ? state.earned.q21 : "0.00000000") + " Q21";
  // Memory is what makes this proof of work worthwhile: a specialized machine
  // is useless against a table that must fit in RAM, and that grows over
  // time. The figure deserved a screen.
  document.getElementById("mining-memory").textContent = formatBytes(state.memory_bytes);
  paintPace(state);
  paintFinds(state.found || [], Number(state.blocks_found) || 0);
  RATE_HISTORY.push(Number(state.attempts_per_second) || 0);
  while (RATE_HISTORY.length > 60) RATE_HISTORY.shift();
  sparkline(RATE_HISTORY);
}

// The log of blocks found. Each row: which block, when, how much — and the
// height is a link to the explorer, served by the same node on the same port.
// The mining pick is a hard-coded drawing; everything that comes from the
// node goes through `esc`.
let lastFound = null;

function shortWhen(ts){
  const d = new Date(Number(ts) * 1000);
  return d.toLocaleDateString(q21Locale()) + " " + d.toLocaleTimeString(q21Locale(),
    {hour: "2-digit", minute: "2-digit"});
}

function paintFinds(list, total){
  const zone = document.getElementById("mining-finds");
  if (!list.length){
    zone.innerHTML = '<div class="note"><p>No block found yet. ' +
      'It is a lottery: the switch above buys attempts, and luck ' +
      'decides when.</p></div>';
    lastFound = null;
    return;
  }
  const icon = '<svg viewBox="0 0 24 24" aria-hidden="true">' +
    '<path d="M13 2L4 14h6l-1 8 9-12h-6z"></path></svg>';
  const rows = list.map((t, i) => {
    const fresh = i === 0 && lastFound !== null &&
      String(t.height) !== lastFound ? " fresh" : "";
    return '<div class="find' + fresh + '">' +
      '<span class="icon">' + icon + '</span>' +
      '<span class="what">' +
        '<a href="/#/block/' + esc(String(t.height)) + '" target="_blank" rel="noopener">' +
          'Block ' + esc(String(t.height)) + '</a>' +
        '<div class="when">' + esc(shortWhen(t.timestamp)) + '</div>' +
      '</span>' +
      '<span class="gain">+ ' + esc(t.reward.q21) + ' Q21</span>' +
      '</div>';
  });
  if (total > list.length){
    rows.push('<p class="help">' + esc(String(total - list.length)) +
      ' earlier block(s) found — all counted in the total earned.</p>');
  }
  zone.innerHTML = rows.join("");
  lastFound = String(list[0].height);
}

async function loadMining(){
  try{
    paintMining(await call("getmining"));
  }catch(e){ /* the general refresh already reports the failure */ }
}

document.getElementById("mining-switch").addEventListener("click", async () => {
  if (miningBusy) return;
  miningBusy = true;
  const b = document.getElementById("mining-switch");
  const want = b.getAttribute("aria-pressed") !== "true";
  try{
    paintMining(await call("setmining", {active: want}));
  }catch(e){
    showError((want ? "Mining could not be turned on: "
                    : "Mining could not be turned off: ") + e.message);
  }finally{
    miningBusy = false;
  }
});

let reachableBusy = false;
document.getElementById("reachable-switch").addEventListener("click", async () => {
  if (reachableBusy) return;
  reachableBusy = true;
  const b = document.getElementById("reachable-switch");
  const want = b.getAttribute("aria-pressed") !== "true";
  try{
    const res = await call("setreachable", {active: want});
    // The setting is written and becomes the wanted choice on the node side:
    // the following refreshes will paint it identically. Listening, on the
    // other hand, is decided at launch; `paintReachable` says so when needed.
    let mining = false;
    try{ mining = !!(await call("getmining")).active; }catch(e){ /* no wallet: no mining */ }
    paintReachable(Object.assign({}, lastNetInfo, {
      reachable: !!res.reachable,
      reachable_session: res.reachable_session,
      port_mapping: ""
    }), mining);
  }catch(e){
    showError("The setting could not be changed: " + e.message);
  }finally{
    reachableBusy = false;
  }
});

// The mining view refreshes more often than the rest: a rate that moves every
// five seconds does not look like a measurement.
miningTimer = setInterval(() => {
  if (!document.getElementById("view-mine").hidden) loadMining();
}, 1000);

// ---------------------------------------------------------------------------
// The network
// ---------------------------------------------------------------------------
//
// This view does not answer "how many miners?": nobody can, and Q21 less than
// others since the miner changes address with every block. It answers "how
// much work does the network spend", which can be measured, and then turns it
// into equivalent machines — a division, presented as such.

function formatRateLong(n){
  n = Number(n) || 0;
  if (n >= 1e12) return (n / 1e12).toFixed(2) + " T";
  if (n >= 1e9)  return (n / 1e9).toFixed(2) + " G";
  if (n >= 1e6)  return (n / 1e6).toFixed(2) + " M";
  if (n >= 1e3)  return (n / 1e3).toFixed(1) + " k";
  return String(Math.round(n));
}

// Time left, from the measured speed. No estimate is given until the speed
// has been measured: "still computing" is better than a number drawn from a
// one-second sample.
function timeLeft(blocks){
  if (!(blockSpeed > 0.05) || !(blocks > 0)) return "time left unknown";
  const sec = blocks / blockSpeed;
  if (sec < 90) return "about " + Math.round(sec) + " s";
  if (sec < 5400) return "about " + Math.round(sec / 60) + " min";
  return "about " + (sec / 3600).toFixed(1) + " h";
}

function duration(sec){
  sec = Number(sec) || 0;
  if (sec >= 86400) return (sec / 86400).toFixed(1) + " day(s)";
  if (sec >= 3600)  return (sec / 3600).toFixed(1) + " hour(s)";
  if (sec >= 60)    return Math.round(sec / 60) + " minute(s)";
  return Math.round(sec) + " second(s)";
}

function paintTor(info){
  const wanted = !!info.tor;
  const session = !!info.tor_session;
  const b = document.getElementById("tor-switch");
  if (!b) return;
  b.setAttribute("aria-pressed", wanted ? "true" : "false");
  b.setAttribute("aria-label", wanted ? "Stop using Tor" : "Use Tor");
  document.getElementById("tor-title").textContent =
    session ? "You are anonymous with Tor" : "Tor is off";
  document.getElementById("tor-sub").textContent = session
    ? "Your connection goes through Tor: no one can see your internet address or know where you are."
    : "Other computers on the network see your internet address. Turn Tor on to stay anonymous.";
  // A copy built without its own Tor (Raspberry Pi, Linux on ARM) uses the
  // one already running on the computer: the sentence says which.
  const source = document.getElementById("tor-source");
  if (source && info.tor_source !== undefined){
    source.textContent = info.tor_source && info.tor_source !== "bundled"
      ? "On this computer, the wallet uses the Tor already installed: the Tor service, or Tor Browser left open."
      : "Tor is already included in the wallet: nothing to install, it starts by itself.";
  }
  const state = document.getElementById("tor-state");
  if (wanted !== session){
    state.textContent = wanted
      ? "Tor will be used the next time the wallet starts."
      : "Tor will no longer be used the next time the wallet starts.";
  } else if (session && info.tor_bootstrap !== null && info.tor_bootstrap !== undefined
             && Number(info.tor_bootstrap) < 100){
    // The Tor shipped with the wallet, still building its circuits.
    state.textContent = "Tor is starting: " + Number(info.tor_bootstrap) + " %";
  } else if (session && Number(info.peers || 0) === 0){
    state.textContent = info.tor_source === "bundled"
      ? "Tor is on, but no connection has gone through it yet: Tor is still connecting, or this network blocks it."
      : "Tor is on, but no connection could be made through it: is Tor (or Tor Browser) running?";
  } else if (session){
    // A count only: how many computers this wallet talks to, all through Tor.
    const n = Number(info.peers || 0);
    state.textContent = n === 1 ? "Connected to 1 node through Tor"
                                : "Connected to " + n + " nodes through Tor";
  } else {
    state.textContent = "";
  }
}

let torBusy = false;
document.getElementById("tor-switch").addEventListener("click", async () => {
  if (torBusy) return;
  torBusy = true;
  const b = document.getElementById("tor-switch");
  const want = b.getAttribute("aria-pressed") !== "true";
  try{
    const res = await call("settor", {active: want});
    paintTor(Object.assign({}, lastNetInfo, {tor: !!res.tor, tor_session: !!res.tor_session}));
  }catch(e){
    showError("The Tor setting could not be changed: " + e.message);
  }finally{
    torBusy = false;
  }
});

function paintReachable(info, miningActive){
  const active = !!info.reachable;
  const listening = info.reachable_session === undefined ? active : !!info.reachable_session;
  // Behind Tor, reachable means an onion service: no address to expose.
  paintExposure("reachable-warning", !!miningActive && (active || listening) && !info.tor_session);
  const b = document.getElementById("reachable-switch");
  b.setAttribute("aria-pressed", active ? "true" : "false");
  b.setAttribute("aria-label", active ? "Stop being a node" : "Become a node");
  // Behind Tor, being reachable is being a hidden node: no port opened, no
  // address shown. The card says so instead of talking about the router.
  const hidden = !!info.tor_session;
  document.getElementById("reachable-title").textContent = !active
    ? "You use the network"
    : hidden ? "You are a hidden node" : "You are a node";
  document.getElementById("reachable-sub").textContent = !active
    ? "Your wallet connects to others to work. That is all it needs."
    : hidden
      ? "Others can also connect to you: you make the network stronger while staying anonymous. Thank you!"
      : "Others can also connect to you: you make the network stronger. Thank you!";
  // The note follows the Tor choice, which applies at the next launch, as
  // this one does.
  document.getElementById("reachable-note").textContent = (info.tor || hidden)
    ? "With Tor, no one knows where you are. The change applies the next time the wallet starts."
    : "Your internet address will be visible: turn Tor on just above to hide it.";
  // The wanted choice and the current session may differ: listening is
  // decided at launch. We say so, rather than show a router state that no
  // longer matches the choice displayed.
  const state = document.getElementById("reachable-state");
  const session = info.reachable_session === undefined ? active : !!info.reachable_session;
  if (active !== session){
    state.textContent = active
      ? "Your wallet will be a node the next time it starts."
      : "Your wallet will stop being a node the next time it starts.";
    return;
  }
  // The real state of the router port opening, honestly: what the router
  // answered, never a "reachable" that cannot be proven from here.
  // The node sends a short code, never the public address: a screenshot of
  // this tab must not reveal where its owner lives.
  if (hidden){
    state.textContent = !active ? "" : reachWords(info);
    return;
  }
  const mapping = (info.port_mapping || "").trim();
  let text = "";
  if (active && mapping === "failed") text = "Your router did not open the port: your wallet stays a client.";
  else if (active && mapping === "open NAT-PMP") text = "Your router opened the port (NAT-PMP).";
  else if (active && mapping === "open UPnP") text = "Your router opened the port (UPnP).";
  else if (active && mapping.startsWith("open")) text = "Your router opened the port.";
  state.textContent = text;
}

// The last full information the Network page was painted from: a switch's
// reply carries only its own setting, and is merged into it.
let lastNetInfo = {};

async function loadNetwork(){
  try{
    const r = await call("getnetworkhashrate");
    document.getElementById("network-peers").textContent = String(r.peers);
    try{
      let mining = false;
      try{ mining = !!(await call("getmining")).active; }catch(e){ /* no wallet: no mining */ }
      const info = await call("getinfo");
      lastNetInfo = info;
      paintReachable(info, mining);
      paintTor(info);
    }catch(e){ /* the tab stays useful without this detail */ }

    // What *your* machine does, next to what the network does. The two
    // figures side by side answer the question one really asks: "what share
    // is mine". With mining off, it is not made up.
    let mine = 0;
    try { mine = Number((await call("getmining")).attempts_per_second) || 0; } catch (e) { mine = 0; }
    document.getElementById("network-mine").textContent =
      mine > 0 ? formatRateLong(mine) + " attempts/s" : "stopped";

    if (!r.measurable){
      document.getElementById("network-big").innerHTML =
        '<span class="big">—</span>';
      document.getElementById("network-note").textContent =
        "Not enough blocks yet to measure anything. " +
        "At least two are needed, spread out in time.";
      document.getElementById("network-share").textContent =
        "the network cannot be measured yet";
      return;
    }

    // `network_rate_milli` arrives as a string: it can exceed what a Number
    // represents exactly. It is displayed from the string, and only converted
    // for the division into equivalent machines, where the order of magnitude
    // is enough and where an "about" is announced anyway.
    // The node returns thousandths: below one unit of work per second, an
    // integer division would have returned zero, and zero reads as "network
    // stopped".
    const rate = Number(r.network_rate_milli) / 1000;
    document.getElementById("network-big").innerHTML =
      '<span class="big">' + esc(formatRateLong(rate)) + '</span>' +
      '<span class="unit">attempts/s</span>';
    document.getElementById("network-note").textContent =
      "Measured over " + r.blocks_examined + " block(s), or " + duration(r.seconds_examined) +
      " of chain time. This figure is not declared by anyone: it is derived from the work " +
      "actually spent to produce them.";

    // The share your machine carries, under its rate. Without a local measure
    // — mining is off — it is not made up.
    const share = document.getElementById("network-share");
    if (mine > 0 && rate > 0){
      if (mine >= rate){
        // The pace measured on your machine right now exceeds the network's
        // average over its window of blocks: either you produce most of the
        // recent blocks, or you just sped up and the average has not caught
        // up. A percentage that compares two different bases would lie.
        share.textContent = "at this rate, you produce most of the recent blocks";
      } else {
        const p = Math.round((mine / rate) * 100);
        share.textContent = "about " + p + "% of the network's measured power";
      }
    } else {
      share.textContent = "turn mining on to see your share";
    }
  }catch(e){ /* the general loop already reports a node failure */ }
}

// The network view refreshes at the same pace as the mining view as long as
// it is visible.
setInterval(() => {
  if (!document.getElementById("view-network").hidden) loadNetwork();
}, 4000);

// ---------------------------------------------------------------------------
// All addresses
// ---------------------------------------------------------------------------

// `listaddresses` returns an **array** of `{address, key_index, consumed}`
// objects, not an object carrying a list of strings. The first version of
// this function assumed the second form: it showed "no address" on a wallet
// that had a hundred and forty-nine. That is the kind of defect no review
// finds and a test against a real node brings out in three seconds.
const ADDRESSES_SHOWN = 25;

// --- The address book.
//
// Q21 encourages giving a different address to each correspondent: that is
// what prevents payments from being linked together. The price shows after a
// month — four hundred strings of characters, and no idea who is who. Three
// things restore it: a free name per address, a search, and a way to go back
// beyond the last twenty-five.
//
// The full list is kept here rather than requested again at each keystroke:
// the node derives the addresses, and redoing four hundred derivations at each
// letter typed would make the search sluggish.
let book = [];
let bookShown = ADDRESSES_SHOWN;
let bookFilter = "";
// Addresses derived by mining are tucked away by default: they have already
// received their reward and need not be handed out. The owner can unfold
// them, and a search always goes through them.
let bookAll = false;

async function listAddresses(){
  const zone = document.getElementById("address-list");
  try{
    const r = await call("listaddresses");
    const list = Array.isArray(r) ? r : (r.addresses || []);
    // Most recent first: the one just created is the one being looked for.
    book = list.slice().reverse();
    renderBook();
    renderMyAddress();
  }catch(e){
    zone.innerHTML = '<div class="warn"><p>' + esc(e.message) + '</p></div>';
  }
}

// --- The address to give.
//
// "Give me your wallet address" had no answer on this screen: an address only
// appeared after pressing "New address", among a list of derived ones. A
// newcomer did not know which to copy. The answer is now at the top: the most
// recent address the owner requested and has not used to sign. If there is
// none yet, one is requested, once.
let myAddressAsked = false;

async function renderMyAddress(){
  const zone = document.getElementById("my-address");
  const e = book.find(x => isShown(x) && !x.consumed);
  if (!e && !myAddressAsked){
    myAddressAsked = true;
    try{
      await call("getnewaddress");
      await listAddresses();
    }catch(err){
      zone.innerHTML = '<div class="warn"><p>' + esc(err.message) + '</p></div>';
    }
    return;
  }
  if (!e){
    zone.innerHTML = '<p class="help">The “New address” button below creates one.</p>';
    return;
  }
  const a = String(e.address);
  zone.innerHTML =
    '<div class="address"><span class="txt">' + esc(a) + '</span></div>' +
    '<div class="buttons">' +
      '<button type="button" class="action" data-copy="' + esc(a) + '">Copy the address</button>' +
      '<a class="flat" href="/#/address/' + esc(a) + '" target="_blank" rel="noopener">See it in the explorer</a>' +
    '</div>';
}

document.getElementById("my-address").addEventListener("click", ev => {
  const c = ev.target.closest("button[data-copy]");
  if (c) copyText(c.dataset.copy, c);
});

// An address matches the search by its name, its number or part of its
// address. The number can be searched as "12" as well as "#12": the user is
// not made to guess the expected form.
function matches(e, f){
  if (!f) return true;
  const name = String(e.label || "").toLowerCase();
  const adr = String(e.address || "").toLowerCase();
  const num = String(e.key_index);
  return name.includes(f) || adr.includes(f) || num === f || ("#" + num) === f;
}

// An address is "to be shown" if the owner requested it or named it. The
// others are those from mining and from restores.
function isShown(e){
  return !!(e.requested || e.label);
}

function renderBook(){
  const zone = document.getElementById("address-list");
  const count = document.getElementById("address-count");
  const more = document.getElementById("more-zone");
  const mining = document.getElementById("mining-zone");
  const miningButton = document.getElementById("mining-addresses-button");
  if (!book.length){
    zone.innerHTML = '<div class="note"><p>No address derived yet. ' +
      'The button above creates one.</p></div>';
    count.textContent = "";
    more.hidden = true;
    mining.hidden = true;
    return;
  }
  const f = bookFilter.trim().toLowerCase();
  const tucked = book.filter(e => !isShown(e)).length;
  // A search goes through everything: whoever types "#12" wants the twelfth,
  // whether it comes from mining or not. Without a search, only the requested
  // ones are shown.
  const base = (f || bookAll) ? book : book.filter(isShown);
  miningButton.textContent = bookAll
    ? "Hide the mining addresses"
    : "Also show the " + tucked + " mining address(es)";
  mining.hidden = !tucked || !!f;
  const visible = base.filter(e => matches(e, f));
  if (!visible.length && !f && !bookAll){
    zone.innerHTML = '<div class="note"><p>No requested address yet. ' +
      'The “New address” button creates one, which you ' +
      'can name. Your ' + esc(String(tucked)) + ' mining address(es) ' +
      'are tucked away: they received your rewards and count in ' +
      'your balance.</p></div>';
    count.textContent = "";
    more.hidden = true;
    return;
  }
  if (!visible.length){
    zone.innerHTML = '<div class="note"><p>No address matches ' +
      '“' + esc(bookFilter.trim()) + '”. All ' + esc(String(book.length)) +
      ' of your addresses remain valid.</p></div>';
    count.textContent = "";
    more.hidden = true;
    return;
  }
  const page = visible.slice(0, bookShown);
  zone.innerHTML = page.map(e => {
    const a = String(e.address);
    const index = String(e.key_index);
    const name = e.label ? esc(String(e.label)) : "unnamed";
    return '<div class="address">' +
      '<span class="index">#' + esc(index) + '</span>' +
      '<span class="content">' +
        '<span class="name' + (e.label ? '' : ' empty') + '">' + name + '</span>' +
        '<span class="txt">' + esc(a) + '</span>' +
      '</span>' +
      (e.consumed ? '<span class="badge gray">used</span>' : '') +
      '<button type="button" class="flat" data-copy="' + esc(a) + '">Copy</button>' +
      '<a class="flat" href="/#/address/' + esc(a) + '" target="_blank" rel="noopener">Explorer</a>' +
      '<button type="button" class="flat" data-name="' + esc(index) + '">' +
        (e.label ? 'Rename' : 'Name') + '</button>' +
      '<span class="edit" hidden data-edit="' + esc(index) + '">' +
        '<input type="text" maxlength="64" value="' + esc(String(e.label || "")) + '" ' +
        'placeholder="who or what it is for — visible only to you">' +
        '<button type="button" class="action" data-save="' + esc(index) + '">Save</button>' +
      '</span>' +
      '</div>';
  }).join("");
  count.textContent = f
    ? visible.length + " address(es) found out of " + book.length
    : (bookAll
        ? book.length + " address(es) in total, " + tucked + " of them from mining"
        : visible.length + " requested address(es)" +
          (tucked ? " · " + tucked + " from mining, tucked away" : ""));
  more.hidden = visible.length <= page.length;
}

document.getElementById("mining-addresses-button").addEventListener("click", () => {
  bookAll = !bookAll;
  bookShown = ADDRESSES_SHOWN;
  renderBook();
});

document.getElementById("address-filter").addEventListener("input", ev => {
  bookFilter = ev.target.value;
  // A search starts over from the top: keeping a pagination inherited from
  // the previous search would make results disappear for no visible reason.
  bookShown = ADDRESSES_SHOWN;
  renderBook();
});

document.getElementById("more-button").addEventListener("click", () => {
  bookShown += ADDRESSES_SHOWN;
  renderBook();
});

// A single listener for the whole list: attaching a handler per row leaks at
// every refresh.
document.getElementById("address-list").addEventListener("click", async ev => {
  const c = ev.target.closest("button[data-copy]");
  if (c){ copyText(c.dataset.copy, c); return; }

  const n = ev.target.closest("button[data-name]");
  if (n){
    const z = document.querySelector('[data-edit="' + n.dataset.name + '"]');
    if (z){ z.hidden = !z.hidden; if (!z.hidden) z.querySelector("input").focus(); }
    return;
  }

  const s = ev.target.closest("button[data-save]");
  if (s){
    const index = s.dataset.save;
    const z = document.querySelector('[data-edit="' + index + '"]');
    const text = z ? z.querySelector("input").value : "";
    s.disabled = true;
    try{
      await call("setaddresslabel",
        '{"key_index":' + Number(index) + ',"label":' + JSON.stringify(text) + '}');
      // The address book is read again rather than patching the row by hand:
      // the node may have trimmed the text, and the screen must show what is
      // saved, not what was typed.
      await listAddresses();
    }catch(e){
      showError("Name not saved: " + e.message);
      s.disabled = false;
    }
  }
});

// Enter means Save: nobody reaches for the button with the mouse after typing
// a name.
document.getElementById("address-list").addEventListener("keydown", ev => {
  if (ev.key !== "Enter") return;
  const z = ev.target.closest("[data-edit]");
  if (!z) return;
  ev.preventDefault();
  z.querySelector("button[data-save]").click();
});

// ---------------------------------------------------------------------------
// Payments kept waiting while the network is full
// ---------------------------------------------------------------------------
//
// When a send is refused because the network is full, the page offers to
// keep the payment: the node then sends it by itself as soon as there is
// room, within 24 hours, never paying more than a maximum fee. Nothing is
// kept without an explicit "Yes, I accept". Before it the page asks the node
// for a preview only, which writes nothing, and keeps nothing itself; "No, I
// cancel", the close button, Escape, a click beside the dialog and leaving
// the screen all mean no.
//
// One dialog serves both modes: the simple Send screen and the full Send tab
// open the same one, with the same figures and the same calls. This section
// sits before the simple mode, whose screens close the dialog when they
// change: its state must exist by then.

// The dialog while it is open: what a yes would cover. Null when closed.
let hold = null;
// A call of the dialog on its way: its buttons wait for the answer.
let holdBusy = false;
// Bumped by every offer and by leaving the screen: a preview that answers
// after the holder has gone elsewhere, or after a newer offer, opens nothing
// (review of 0.6.7).
let holdRound = 0;

// The refusals that mean "the network is full", and nothing else. A wrong
// address, funds too low, an amount too small, too many coins or funds still
// waiting for a block stay plain refusals: keeping such a payment would only
// postpone the same refusal.
function holdWanted(message){
  return /^the mempool is full/i.test(String(message).trim());
}

// A new request id for each dialog, drawn by the browser's random source.
// The node keeps one payment per id: a second click, or a second yes after a
// call that got no answer, can never keep the payment twice.
function holdRequestId(){
  const b = new Uint8Array(16);
  crypto.getRandomValues(b);
  return Array.from(b, x => x.toString(16).padStart(2, "0")).join("");
}

// The destinations and the speed, as every holdpayment call carries them.
// The integers leave as digits, never through a `Number`.
function holdTarget(h){
  const priority = ["economy", "normal", "fast"].includes(h.priority) ? h.priority : "normal";
  const one = d => '"address":' + JSON.stringify(String(d.address)) + ',"units":' + d.units.toString();
  const to = h.destinations.length === 1
    ? one(h.destinations[0])
    : '"destinations":[' + h.destinations.map(d => "{" + one(d) + "}").join(",") + "]";
  return to + ',"priority":"' + priority + '"';
}

// Who a payment goes to, in words: the contact's name, else the address in
// groups of eight, as the review shows it.
function holdWho(address){
  const name = bookName(address);
  return name !== null ? name : chunks(address, 8).join(" ");
}

// The question, as one sentence that the translation tables turn whole into
// the reader's language. Its amounts carry the decimal sign of the language,
// so it is written again when the language changes, and when the maximum fee
// is changed by hand: the sentence always says what a yes covers.
function holdSentence(h){
  return "Your payment of " + simpleExact(h.sum) + " Q21 to " +
    h.destinations.map(d => holdWho(d.address)).join(", ") +
    " cannot leave right away. Do you want to keep it waiting, for 24 hours at most? " +
    "It will leave on its own as soon as possible, with at most " + simpleExact(h.fee) + " Q21 in fees.";
}

// The figures under the question, with the safeguards of the review: the
// address in groups, a stranger and a look-alike name flagged. On the simple
// Send screen the network can be full at the review itself, and this dialog
// is then the first place the address is shown back.
function holdRecap(h){
  return h.destinations.map(d => {
    const name = bookName(d.address);
    return (name !== null
        ? `<div class="l"><span class="k">Contact</span><span class="v" translate="no">${esc(name)}</span></div>`
          + (bookTwin(d.address) ? `<div class="l warn-line"><span class="k">⚠</span><span class="v">This name looks like another contact's. Check the address character by character.</span></div>` : "")
        : "")
      + `<div class="l"><span class="k">Recipient</span><span class="v chunks" translate="no">${html(chunks(d.address, 8).map(g => `<span class="chunk">${esc(g)}</span>`).join(" "))}</span></div>`
      + (name === null
        ? `<div class="l warn-line"><span class="k">⚠</span><span class="v">Not in your contacts. Compare the whole address with the person, group by group: a program can replace a copied address with one that starts and ends the same.</span></div>`
        : "")
      + `<div class="l"><span class="k">Amount</span><span class="v">${esc(simpleExact(d.units))} Q21</span></div>`;
  }).join("");
}

function holdPaint(){
  const h = hold;
  if (!h) return;
  document.getElementById("hold-question").textContent = holdSentence(h);
  document.getElementById("hold-recap").innerHTML = holdRecap(h);
  const field = document.getElementById("hold-fee");
  field.placeholder = LANG === "fr" ? "0,00000000" : "0.00000000";
  // The fee proposed follows the language; a fee typed by hand stays as typed.
  if (!h.typed) field.value = simpleExact(h.fee);
}

// The buttons wait while a call is on its way: a double click sends one yes.
function holdButtons(){
  const h = hold;
  document.getElementById("hold-yes").disabled = holdBusy || !(h && h.valid);
  for (const id of ["hold-no", "hold-close", "hold-fee"]) document.getElementById(id).disabled = holdBusy;
}

// A refusal of the preview, shown as the screen that asked shows any refusal
// of a send: the preview wrote nothing, so no funds have moved.
function holdRefusal(h, m){
  if (h.mode === "simple") return simpleProblemCard(h.title, m, true);
  const plain = sendProblem(m);
  return html(`<div class="warn"><h3>${esc(h.title)}</h3><p>${esc(plain || m)}</p><p>No funds have moved.</p>
    ${html(plain ? `<p class="help">${esc("Technical detail: " + m)}</p>` : "")}</div>`);
}

// Opens the dialog for a send the node refused because the network is full.
// `o.destinations`: [{address, units}]; `o.priority`: the speed chosen;
// `o.out`: where the screen writes what happened; `o.mode`: "simple" or
// "full"; `o.refusal`: the node's words; `o.title`: the title of a refusal
// on that screen; `o.kept`: what the screen does once the payment is kept;
// `o.opener`: where the focus goes back, when it is not the focused element;
// `o.round`: the value of `holdRound` when the send began.
async function holdOffer(o){
  const destinations = o.destinations.map(d => ({address: String(d.address), units: BigInt(d.units)}));
  let sum = 0n;
  for (const d of destinations) sum += d.units;
  const h = {destinations: destinations, sum: sum, priority: o.priority, out: o.out, mode: o.mode,
             title: o.title, kept: o.kept, opener: o.opener || document.activeElement};
  // The holder left the screen while the send was being checked, or while
  // its preview was on its way: no dialog opens over the screen they went
  // to. The refusal is still written on the screen they left, as it was
  // before this dialog existed: back there, they find why nothing left
  // (second review of 0.6.7). A newer dialog already open keeps its place.
  const stale = () => {
    if (!hold) o.out.innerHTML = holdRefusal(h, String(o.refusal));
  };
  if (o.round !== undefined && o.round !== holdRound) return stale();
  const round = ++holdRound;
  try{
    // The only call before a yes: it writes nothing on the node.
    const r = await call("holdpayment", '{"preview":true,' + holdTarget(h) + '}');
    if (round !== holdRound) return stale();
    h.suggested = unitsOf(r.max_fee_suggested);
    // The sentence names the fixed 24 hours: a node announcing another time
    // limit is not offered with a sentence that would be false.
    if (String(r.deadline_hours) !== "24") throw new TypeError("another time limit");
    // The recipients as the node read them, in their standard form: the
    // dialog shows, and the yes holds, the address that will be paid.
    const read = Array.isArray(r.destinations) ? r.destinations : null;
    if (read && read.length === h.destinations.length){
      h.destinations = h.destinations.map((d, i) =>
        ({address: String(read[i].address), units: d.units}));
    }
  }catch(e){
    // The holder has left the screen that asked: the first refusal stands.
    if (round !== holdRound) return stale();
    // A node that does not know the method, or an answer this page cannot
    // read: the first refusal stands, as it did before this dialog existed.
    const m = (e instanceof TypeError || e instanceof SyntaxError || /unknown method/i.test(String(e.message)))
      ? String(o.refusal) : String(e.message);
    o.out.innerHTML = holdRefusal(h, m);
    return;
  }
  h.fee = h.suggested;
  h.valid = true;
  h.typed = false;
  h.unknown = false;
  h.requestId = holdRequestId();
  hold = h;
  document.getElementById("hold-fee-note").textContent = "";
  document.getElementById("hold-error").innerHTML = "";
  holdButtons();
  holdPaint();
  holdPlace();
  document.getElementById("hold-veil").hidden = false;
  document.body.classList.add("hold-open");
  // The dialog itself takes the focus, not one of its buttons: no answer is
  // chosen in advance.
  document.getElementById("hold-dialog").focus();
}

// The veil starts under the bar, which stays usable: its languages redraw the
// dialog, its modes leave it. The bar takes one line or two, by the width.
function holdPlace(){
  const bar = document.querySelector("header");
  document.getElementById("hold-veil").style.top = (bar ? Math.ceil(bar.getBoundingClientRect().bottom) : 0) + "px";
}

window.addEventListener("resize", () => { if (hold) holdPlace(); });

function holdClose(){
  hold = null;
  document.getElementById("hold-veil").hidden = true;
  document.body.classList.remove("hold-open");
}

// The focus goes back where it was, or to the message when that place is
// gone (the confirmation that asked is hidden by now).
function holdFocusBack(h, toMessage){
  const o = h.opener;
  if (!toMessage && o && o.isConnected && o.offsetParent !== null && !o.disabled && o.focus){
    o.focus();
    return;
  }
  h.out.setAttribute("tabindex", "-1");
  h.out.focus();
}

// Every way of saying no ends here: the button, the close button, Escape, a
// click beside the dialog, leaving the screen. No call: the node was only
// asked for the preview, which wrote nothing. After a yes that got no
// answer, the payment may be kept: no then sends the holder to the list
// instead of claiming nothing happened.
function holdNo(){
  const h = hold;
  if (!h || holdBusy) return;
  holdClose();
  h.out.innerHTML = h.unknown
    ? html(`<div class="warn"><h3>Result unknown</h3><p>Look at “Waiting to leave”: if the payment is there, you can cancel it.</p></div>`)
    : html(`<div class="note"><p>Payment canceled. Nothing was sent or debited.</p></div>`);
  if (h.unknown) heldRefresh(true);
  holdFocusBack(h, false);
}

// Another screen, view or mode while the dialog is open: that is a no. And
// while a preview is on its way: its answer will open nothing.
function holdLeave(){
  holdRound++;
  if (hold) holdNo();
}

// What the screen shows once the payment is kept, with a way to cancel it.
function holdKeptCard(r){
  if (r && r.state !== undefined && String(r.state) !== "waiting"){
    return html(`<div class="note held-kept">${render(raw(heldStateMarkup(r)))}</div>`);
  }
  const id = heldIdText(r && r.id);
  return html(`<div class="note held-kept"><p>Your payment is kept waiting; it will leave as soon as possible. Leave the wallet open.</p>${html(id !== null ? `<p><button type="button" class="s-ghost" data-held-cancel="${esc(id)}">Cancel this payment</button></p>` : "")}</div>`);
}

document.getElementById("hold-yes").addEventListener("click", async () => {
  const h = hold;
  if (!h || holdBusy || !h.valid) return;
  holdBusy = true;
  holdButtons();
  document.getElementById("hold-error").innerHTML = "";
  let r = null, failure = null;
  try{
    // What the dialog shows, and nothing else: the destinations, the speed,
    // the maximum fee proposed or typed, and the id of this dialog.
    r = await call("holdpayment", '{' + holdTarget(h) + ',"max_fee":' + h.fee.toString() +
                   ',"request_id":"' + h.requestId + '","accept":true}');
  }catch(e){
    failure = e;
  }finally{
    holdBusy = false;
    holdButtons();
  }
  if (hold !== h) return;
  if (failure){
    const m = String(failure.message);
    const err = document.getElementById("hold-error");
    if (/the wallet does not answer|the wallet has stopped/i.test(m) || failure instanceof SyntaxError){
      // No answer is not a refusal: the payment may be kept. The same id
      // makes a second yes harmless.
      h.unknown = true;
      err.innerHTML = html(`<div class="warn"><p>The wallet did not answer. You can press “Yes, I accept” again: the payment is never kept twice.</p></div>`);
      return;
    }
    const plain = sendProblem(m);
    err.innerHTML = html(`<div class="warn"><p>${esc(plain || m)}</p>${html(plain ? `<p class="help">${esc("Technical detail: " + m)}</p>` : "")}</div>`);
    return;
  }
  holdClose();
  h.out.innerHTML = holdKeptCard(r);
  if (typeof h.kept === "function") h.kept();
  holdFocusBack(h, true);
  heldRefresh(true);
  refresh();
});

for (const id of ["hold-no", "hold-close"]) document.getElementById(id).addEventListener("click", holdNo);

document.getElementById("hold-veil").addEventListener("click", ev => {
  if (ev.target === document.getElementById("hold-veil")) holdNo();
});

document.getElementById("hold-dialog").addEventListener("keydown", ev => {
  if (ev.key === "Escape"){
    ev.preventDefault();
    holdNo();
    return;
  }
  if (ev.key !== "Tab") return;
  // The focus stays in the dialog while it is open.
  const box = document.getElementById("hold-dialog");
  const items = Array.from(box.querySelectorAll("button, input")).filter(x => !x.disabled && x.offsetParent !== null);
  if (!items.length) return;
  const first = items[0], last = items[items.length - 1];
  if (ev.shiftKey && (document.activeElement === first || document.activeElement === box)){
    ev.preventDefault();
    last.focus();
  } else if (!ev.shiftKey && document.activeElement === last){
    ev.preventDefault();
    first.focus();
  }
});

// The maximum fee may be raised by hand, never lowered under the one the node
// proposes. While the field does not read, yes waits.
document.getElementById("hold-fee").addEventListener("input", () => {
  const h = hold;
  if (!h) return;
  h.typed = true;
  const f = unitsFromQ21(document.getElementById("hold-fee").value);
  const note = f === null
    ? "Invalid fee. Expected a number in Q21, with at most eight decimal places."
    : (f < h.suggested ? "The maximum fee cannot be lower than the one proposed." : "");
  document.getElementById("hold-fee-note").textContent = note;
  h.valid = note === "";
  if (h.valid){
    h.fee = f;
    document.getElementById("hold-question").textContent = holdSentence(h);
  }
  holdButtons();
});

// --- The list "Waiting to leave", and what the balance sets aside.
//
// The node lists every payment it keeps, and the finished ones for 48 hours:
// left, canceled, or expired after 24 hours. The page reads the list with its
// own timers, only while a list is in view; it counts the time left down
// between two reads.
let heldList = null;
let heldAt = 0;
let heldUnits = 0n;
let heldRound = 0;
let heldLoading = false;
let heldProblem = "";
// The node could not read its file of held payments and kept it aside: the
// payments in it will not leave. Said in the page's own words, never in the
// node's, which are English whatever the language of the page.
let heldStoreProblem = false;
let heldBookAsked = false;
const heldIds = new Map();
const heldCanceling = new Set();
const heldShown = {};
const HELD_ZONES = [["s-held", "s-held-list"], ["held-send", "held-send-list"], ["held-activity", "held-activity-list"]];

// What getbalance sets aside; a node that does not say sets nothing aside.
function heldOf(b){
  try{
    return (b && b.held !== undefined && b.held !== null) ? unitsOf(b.held) : 0n;
  }catch(e){
    return 0n;
  }
}

// What a send may take now: the spendable balance less what is set aside for
// payments waiting to leave. The node refuses a send that would eat into it;
// the page counts the same way, so "Available" and its own check never offer
// what the node will refuse.
function sendableOf(b){
  const left = unitsOf(b.spendable) - heldOf(b);
  return left > 0n ? left : 0n;
}

// An id as the node gave it: a short string of letters, digits, "-" or "_",
// or a whole number. Anything else gets no button. Its kind is kept, so that
// the id goes back to the node as it came.
function heldIdText(id){
  const ok = (typeof id === "string" && /^[0-9A-Za-z_-]{1,64}$/.test(id))
    || (typeof id === "number" && Number.isSafeInteger(id) && id >= 0);
  if (!ok) return null;
  heldIds.set(String(id), id);
  return String(id);
}

function heldIdJson(t){
  const id = heldIds.get(t);
  return typeof id === "number" ? String(id) : JSON.stringify(String(id));
}

// The time left, from the node's count, less what has passed since the read.
function heldLeft(p){
  const passed = Math.floor((Date.now() - heldAt) / 1000);
  const s = Math.max(0, (Number(p.seconds_left) || 0) - passed);
  const m = Math.max(1, Math.ceil(s / 60));
  return m >= 60 ? Math.floor(m / 60) + " h " + (m % 60) + " min left" : m + " min left";
}

// Where a kept payment stands, in words. Only a payment still waiting can be
// canceled; one leaving right now cannot, and one that left links to the
// explorer of this same node, its reference checked first.
function heldStateMarkup(p){
  const state = String(p && p.state);
  if (state === "waiting"){
    const id = heldIdText(p.id);
    return `<div class="held-state"><span class="badge pending">${render(spinner())}<span>${esc(heldLeft(p))}</span></span>${html(id !== null ? `<button type="button" class="s-ghost" data-held-cancel="${esc(id)}">Cancel this payment</button>` : "")}</div>`;
  }
  if (state === "departing"){
    return `<div class="held-state"><span class="badge pending">${render(spinner())}<span>Leaving now</span></span><p class="help">It is leaving right now and can no longer be canceled.</p></div>`;
  }
  if (state === "sent"){
    const link = /^[0-9a-f]{64}$/.test(String(p.txid))
      ? `<a class="flat" href="/#/tx/${esc(p.txid)}" target="_blank" rel="noopener">See it in the explorer</a>`
      : "";
    return `<div class="held-state"><p class="ok">Your payment has left.</p>${html(link)}</div>`;
  }
  if (state === "canceled"){
    return `<div class="held-state"><p class="help">Payment canceled. Nothing was sent or debited.</p></div>`;
  }
  if (state === "expired"){
    return `<div class="held-state"><p class="held-expired">Your payment could not leave in 24 hours. Nothing was sent or debited.</p></div>`;
  }
  return "";
}

// Who a kept payment goes to, as markup: a contact's name, else the address
// in groups. Never translated.
function heldWho(address){
  const name = bookName(address);
  return name !== null
    ? `<b>${esc(name)}</b>`
    : `<span>${html(chunks(address, 8).map(g => `<span class="chunk">${esc(g)}</span>`).join(""))}</span>`;
}

// One kept payment: to whom, how much, the most it may pay, where it stands.
function heldRow(p){
  const dests = Array.isArray(p.destinations) ? p.destinations : [];
  let sum = 0n;
  for (const d of dests) sum += unitsOf(d.units);
  return html(`<div class="held-row">
    <div class="held-top"><span class="held-who" translate="no">${html(dests.map(d => heldWho(String(d.address))).join("<br>"))}</span><span class="held-amt">${esc(simpleExact(sum))} Q21</span></div>
    <div class="held-fee"><span>Maximum fee</span> <span>${esc(simpleExact(unitsOf(p.max_fee)))} Q21</span></div>
    ${render(raw(heldStateMarkup(p)))}
  </div>`);
}

// The three places of the list: the simple Home, the full Send and Activity
// tabs. Each shows only when there is something to show, and is rebuilt only
// when what it shows changes: a refresh must not take the focus away from a
// button.
function paintHeld(force){
  let rows = "";
  for (const p of (heldList || [])){
    try{ rows += heldRow(p); }catch(e){ /* an entry this page cannot read is left out */ }
  }
  const store = heldStoreProblem
    ? html(`<div class="warn"><p>The list of payments kept waiting could not be read: none of them will leave. Look at your history before sending again.</p></div>`)
    : "";
  const markup = store + (heldProblem ? html(`<div class="warn"><p>${esc(heldProblem)}</p></div>`) : "") + rows;
  const key = LANG + "|" + markup;
  for (const [zone, box] of HELD_ZONES){
    document.getElementById(zone).hidden = !rows && !heldStoreProblem;
    if (!force && heldShown[box] === key) continue;
    heldShown[box] = key;
    document.getElementById(box).innerHTML = markup;
  }
  // Names read better than addresses: the contacts are read once, if needed.
  if (rows && !heldBookAsked){
    heldBookAsked = true;
    loadBook().then(() => paintHeld(true));
  }
}

// Under the balance, in both modes: what is set aside for payments waiting
// to leave, counted apart.
function paintHeldBalance(){
  const some = heldUnits > 0n;
  document.getElementById("s-held-line").hidden = !some;
  document.getElementById("s-held-v").textContent = simpleRowAmount(heldUnits, true);
  document.getElementById("balance-held").hidden = !some;
  document.getElementById("balance-held-v").textContent = q21FromUnits(heldUnits);
}

function heldInView(){
  if (MODE === "simple") return SCREEN === "home";
  return !document.getElementById("view-send").hidden || !document.getElementById("view-activity").hidden;
}

// Called by the general refresh, every few seconds, and when a list comes
// into view: read again while something waits or leaves, otherwise once a
// minute. `force`: right after a yes or a cancel.
async function heldRefresh(force){
  if (!force){
    if (document.hidden || !heldInView() || heldLoading) return;
    const moving = heldUnits > 0n || (heldList || []).some(p => p.state === "waiting" || p.state === "departing");
    if (heldList !== null && !moving && Date.now() - heldAt < 60000){
      paintHeld(false);
      return;
    }
  }
  const round = ++heldRound;
  heldLoading = true;
  try{
    const r = await call("listheldpayments");
    if (round !== heldRound) return;
    heldList = Array.isArray(r && r.payments) ? r.payments : [];
    heldStoreProblem = !!(r && typeof r.store_problem === "string" && r.store_problem.trim() !== "");
    heldAt = Date.now();
    if (r && r.set_aside) heldUnits = heldOf({held: r.set_aside});
  }catch(e){
    // A node that keeps no payment, or no answer: the list stays as it was.
    if (round !== heldRound) return;
    if (heldList === null) heldList = [];
    heldAt = Date.now();
  }finally{
    if (round === heldRound) heldLoading = false;
  }
  paintHeld(false);
  paintHeldBalance();
}

// "Cancel this payment", in the message after a yes or in a list. A payment
// leaving right now, or already left, cannot be canceled: the node refuses,
// and the list read again says which.
document.addEventListener("click", async ev => {
  const b = ev.target && ev.target.closest ? ev.target.closest("button[data-held-cancel]") : null;
  if (!b) return;
  const t = String(b.dataset.heldCancel);
  if (!heldIds.has(t) || heldCanceling.has(t)) return;
  heldCanceling.add(t);
  b.disabled = true;
  heldProblem = "";
  const card = b.closest(".held-kept");
  let failure = null;
  try{
    await call("cancelheldpayment", '{"id":' + heldIdJson(t) + '}');
  }catch(e){
    failure = e;
  }finally{
    heldCanceling.delete(t);
    b.disabled = false;
  }
  await heldRefresh(true);
  const now = (heldList || []).find(p => String(p.id) === t);
  if (!failure){
    if (card) card.innerHTML = html(`<p>Payment canceled. Nothing was sent or debited.</p>`);
  } else if (now && String(now.state) !== "waiting"){
    if (card) card.innerHTML = heldStateMarkup(now);
  } else {
    heldProblem = String(failure.message);
    if (card) card.insertAdjacentHTML("beforeend", html(`<p class="help">${esc(heldProblem)}</p>`));
    paintHeld(true);
  }
  refresh();
});

// The figures follow the language at once: the sentence of the dialog and
// the amounts of the lists carry its decimal sign.
new MutationObserver(() => {
  holdPaint();
  paintHeld(true);
  paintHeldBalance();
}).observe(document.documentElement, {attributes: true, attributeFilter: ["lang"]});

// ---------------------------------------------------------------------------
// Simple mode (wallet V1)
// ---------------------------------------------------------------------------
//
// The page opens on four things: mine, see what one has, receive, send. Every
// other function of the wallet stays in the full mode, unchanged, one click
// away. The choice is not stored: each launch starts simple again, as decided
// on 27/12/2026, and the storage rule of this page stays whole.

let MODE = "simple";

function setMode(m){
  holdLeave();
  MODE = m === "full" ? "full" : "simple";
  document.body.classList.toggle("mode-simple", MODE === "simple");
  document.body.classList.toggle("mode-full", MODE === "full");
  for (const b of document.querySelectorAll("#modes button[data-mode]")){
    b.setAttribute("aria-pressed", b.dataset.mode === MODE ? "true" : "false");
  }
  if (MODE === "simple") simpleTick();
  if (MODE === "simple" && SCREEN === "send") paintSimpleContacts();
}

document.getElementById("modes").addEventListener("click", ev => {
  const b = ev.target.closest("button[data-mode]");
  if (b) setMode(b.dataset.mode);
});

// A button of the simple mode that leads to a view of the full mode, or to
// another screen of the simple mode.
document.getElementById("simple").addEventListener("click", ev => {
  const f = ev.target.closest("button[data-full]");
  if (f){
    setMode("full");
    show(f.dataset.full);
    // Too many small coins for one payment: the full mode's remedy, shown
    // where it works.
    if (f.dataset.gather){
      document.getElementById("send-result").innerHTML =
        html(`<div class="warn"><h3>Payment rejected</h3><p>${esc(sendProblem("consolidate: more coins than one transaction"))}</p><p>No funds have moved.</p>${html(gatherOffer())}</div>`);
    }
    return;
  }
  const g = ev.target.closest("button[data-s-go]");
  if (g){
    // "See all" means all: the filter left on the History screen is reset.
    if (g.dataset.sGo === "history") setSimpleKind("all");
    showSimple(g.dataset.sGo);
  }
});

// An amount as the simple mode shows it: two decimals, cut and never rounded
// up — a hundredth that is not there would be a small lie about money. The
// exact amount, to the unit, is in the full mode.
function simpleAmount(units){
  const u = BigInt(units);
  const neg = u < 0n;
  const a = neg ? -u : u;
  const whole = a / UNITS_PER_Q21;
  const cents = (a % UNITS_PER_Q21) / 1000000n;
  const sep = LANG === "fr" ? "," : ".";
  return (neg ? "−" : "") + whole.toLocaleString(q21Locale()) + sep + String(cents).padStart(2, "0");
}

function paintSimpleBalance(b){
  const all = simpleAmount(unitsOf(b.spendable));
  const cut = all.length - 3;
  document.getElementById("s-balance").innerHTML =
    html(`${esc(all.slice(0, cut))}<span class="s-cents">${esc(all.slice(cut))}</span><span class="s-unit">Q21</span>`);
  const later = unitsOf(b.immature);
  document.getElementById("s-pending").hidden = !(later > 0n);
  document.getElementById("s-pending-v").textContent = simpleAmount(later);
  heldUnits = heldOf(b);
  paintHeldBalance();
}

function paintSimpleMining(state){
  const on = !!state.active;
  // The same warning as the Mine tab: a reachable node without Tor sends
  // its blocks from the owner's internet address.
  paintExposure("s-mining-warning", on && !!state.reachable && !state.tor);
  const b = document.getElementById("s-mine");
  b.setAttribute("aria-pressed", on ? "true" : "false");
  b.disabled = !state.possible;
  document.getElementById("s-mine-hint").textContent = !state.possible
    ? "This node cannot mine" : (on ? "On · press to stop" : "Press to mine");
  document.getElementById("s-mine-title").textContent = on
    ? "Your computer is mining Q21" : "One click to mine with your computer";
  document.getElementById("s-line-on").hidden = !on;
  document.getElementById("s-line-off").hidden = on;
  document.getElementById("s-rate").textContent = formatRate(state.attempts_per_second);
  document.getElementById("s-earned").textContent = simpleAmount(state.earned ? unitsOf(state.earned) : 0n);
  document.getElementById("s-blocks").textContent = String(state.blocks_found);
}

// The three latest movements, as words a newcomer reads: a reward, a payment
// sent, a payment received. The table with every column is in the full mode.
const S_ICONS = {
  mining: '<path d="M13 2L4 14h6l-1 8 9-12h-6z"></path>',
  out: '<path d="M12 20V7"></path><path d="M6 12l6-6 6 6"></path>',
  in: '<path d="M12 4v13"></path><path d="M6 12l6 6 6-6"></path>'
};

// An exact amount, to the unit, with the decimal sign of the language: the
// review and the receipt of a payment show every digit.
function simpleExact(units){
  const t = q21FromUnits(units);
  return LANG === "fr" ? t.replace(".", ",") : t;
}

// A movement smaller than a hundredth would read "0.00": it is written whole,
// to the unit, its trailing zeros dropped. A fee of 0.00001017 is not zero.
//
// An amount that left (`outgoing`) is never cut: "− 1.00" for 1.00001017
// would hide the fee, and the balance would drop more than the history says.
function simpleRowAmount(units, outgoing){
  const u = BigInt(units);
  const a = u < 0n ? -u : u;
  if (a === 0n || (a >= 1000000n && !(outgoing && a % 1000000n !== 0n))) return simpleAmount(u);
  if (a >= 1000000n) return simpleExact(u).replace(/0+$/, "");
  return (u < 0n ? "−" : "") + "0" + (LANG === "fr" ? "," : ".") +
    String(a).padStart(8, "0").replace(/0+$/, "");
}

// A date of the History screen: local time, the month in words.
function longWhen(ts){
  return new Date(Number(ts) * 1000).toLocaleString(q21Locale(),
    {day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit"});
}

// One movement as a line a newcomer reads. On the History screen (`long`),
// the date is whole and a link leads to the explorer.
function simpleMoveRow(m, long){
  const mining = String(m.kind) === "mining";
  const out = !mining && !!m.net_out;
  const title = m.purpose === "name" ? "Name registration"
    : (mining ? "Mining reward" : (out ? "Payment sent" : "Payment received"));
  const value = out
    ? "− " + (m.amount_out_known === false ? "≥ " : "") + simpleRowAmount(unitsOf(m.net_out), true)
    : "+ " + simpleRowAmount(unitsOf(m.received), false);
  const icon = mining ? S_ICONS.mining : (out ? S_ICONS.out : S_ICONS.in);
  const when = m.pending
    ? html(`<span>pending</span>`)
    : html(`<span>${esc(long ? longWhen(m.timestamp) : shortWhen(m.timestamp))} · #${esc(String(m.height))}</span>`);
  const link = (long && /^[0-9a-f]{64}$/.test(String(m.txid)))
    ? html(`<a class="s-ext" href="/#/tx/${esc(m.txid)}" target="_blank" rel="noopener" title="See it in the explorer"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M14 4h6v6"></path><path d="M20 4l-9 9"></path><path d="M18 14v6H4V6h6"></path></svg></a>`)
    : "";
  return html(`<div class="s-move"><span class="ic"><svg viewBox="0 0 24 24" aria-hidden="true">${render(raw(icon))}</svg></span>
    <span class="what"><b>${esc(title)}</b>${render(raw(when))}</span>
    <span class="amt${html(out ? " out" : "")}">${esc(value)} Q21</span>${render(raw(link))}</div>`);
}

function paintSimpleRecent(h){
  const zone = document.getElementById("s-recent");
  const list = (h && Array.isArray(h.movements)) ? h.movements.slice(0, 3) : [];
  zone.innerHTML = list.length
    ? list.map(m => simpleMoveRow(m, false)).join("")
    : html(`<p class="help">Nothing yet. Press the button to mine, or receive Q21.</p>`);
}

let simpleBusy = false, simpleSeenHeight = null, simpleSeenAt = 0;
// The last history read, kept to be written again in another language: its
// dates and amounts are formatted here, not by the translation tables.
let simpleHistory = null, simpleHistoryLang = null;

async function simpleTick(){
  if (MODE !== "simple" || simpleBusy) return;
  simpleBusy = true;
  try{
    const [balance, mining] = await Promise.all([call("getbalance"), call("getmining")]);
    paintSimpleBalance(balance);
    paintSimpleMining(mining);
    // The history is read again when a block arrives, or every half minute
    // for a payment still waiting: not at every tick, it costs a chain scan.
    if (lastHeight !== simpleSeenHeight || Date.now() - simpleSeenAt > 30000){
      simpleSeenHeight = lastHeight;
      simpleSeenAt = Date.now();
      simpleHistory = await call("listtransactions", '{"limit":3}');
      simpleHistoryLang = null;
      if (SCREEN === "history") simpleHistoryLoad(false);
    }
    if (SCREEN === "history" && sHistory !== null && sHistoryLang !== LANG) paintSimpleHistory(sHistory, null);
    if (SCREEN === "send" && sSendLang !== LANG) paintSimpleSendFigures();
    if (simpleHistory !== null && simpleHistoryLang !== LANG){
      simpleHistoryLang = LANG;
      paintSimpleRecent(simpleHistory);
    }
  }catch(e){ /* the general refresh already reports the failure */ }
  finally{
    simpleBusy = false;
  }
}

document.getElementById("s-mine").addEventListener("click", async () => {
  if (miningBusy) return;
  miningBusy = true;
  const want = document.getElementById("s-mine").getAttribute("aria-pressed") !== "true";
  try{
    const st = await call("setmining", {active: want});
    paintMining(st);
    paintSimpleMining(st);
  }catch(e){
    showError((want ? "Mining could not be turned on: "
                    : "Mining could not be turned off: ") + e.message);
  }finally{
    miningBusy = false;
  }
});

// --- The four screens: Home, Send, Receive, History.
//
// Each one calls the node the way the full mode does, with the same checks;
// what changes is the number of fields. The screen shown is not stored.
const S_SCREENS = ["home", "send", "receive", "history"];
let SCREEN = "home";

function showSimple(name){
  holdLeave();
  SCREEN = S_SCREENS.includes(name) ? name : "home";
  for (const n of S_SCREENS){
    document.getElementById("s-" + n).hidden = (n !== SCREEN);
  }
  for (const b of document.querySelectorAll("#s-nav button[data-s]")){
    if (b.dataset.s === SCREEN) b.setAttribute("aria-current", "page");
    else b.removeAttribute("aria-current");
  }
  if (SCREEN === "send") simpleSendOpen();
  if (SCREEN === "receive") simpleReceiveOpen();
  if (SCREEN === "history") simpleHistoryLoad(true);
  if (SCREEN === "home") heldRefresh(false);
  window.scrollTo(0, 0);
}

document.getElementById("s-nav").addEventListener("click", ev => {
  const b = ev.target.closest("button[data-s]");
  if (b) showSimple(b.dataset.s);
});

// --- Send.
//
// The review asks the node for the exact figures (preparesend): it selects
// the real coins without signing or spending anything, so the fee shown is
// the fee of the transaction that will be built. The payment then goes out
// with that fee as a ceiling: the node computes it again on the transaction
// it really builds, and refuses rather than pay more than what was shown.
let sPriority = "normal";
let sPrepared = null;
let sSendBusy = false;

async function simpleSendOpen(){
  await loadBook();
  paintSimpleContacts();
  simpleWho();
  try{
    const b = await call("getbalance");
    sAvail = sendableOf(b);
    paintSimpleSendFigures();
  }catch(e){ /* the general refresh already reports the failure */ }
}

function paintSimpleContacts(){
  document.getElementById("s-contacts-zone").hidden = !addressBook.length;
  const typed = bookKey(document.getElementById("s-to").value);
  document.getElementById("s-contacts").innerHTML = addressBook.map(e =>
    `<button type="button" class="s-chip" data-to="${esc(e.address)}" aria-pressed="${esc(bookKey(e.address) === typed ? "true" : "false")}" translate="no">${esc((e.looks_like ? "⚠ " : "") + e.name)}</button>`).join("");
}

// The contact's name under the field, when the address typed is one.
function simpleWho(){
  const typed = document.getElementById("s-to").value.trim();
  const name = typed ? bookName(typed) : null;
  document.getElementById("s-who").hidden = name === null;
  document.getElementById("s-who-name").textContent = name === null ? "" : name;
  for (const c of document.querySelectorAll("#s-contacts button[data-to]")){
    c.setAttribute("aria-pressed", bookKey(c.dataset.to) === bookKey(typed) ? "true" : "false");
  }
}

document.getElementById("s-contacts").addEventListener("click", ev => {
  const c = ev.target.closest("button[data-to]");
  if (!c) return;
  document.getElementById("s-to").value = c.dataset.to;
  simpleWho();
  document.getElementById("s-amount").focus();
});

document.getElementById("s-to").addEventListener("input", simpleWho);

document.getElementById("s-speeds").addEventListener("click", ev => {
  const b = ev.target.closest("button[data-p]");
  if (!b) return;
  // One of three fixed words, never free text: it goes into the request.
  sPriority = ["economy", "normal", "fast"].includes(b.dataset.p) ? b.dataset.p : "normal";
  for (const x of document.querySelectorAll("#s-speeds button[data-p]")){
    x.setAttribute("aria-pressed", x.dataset.p === sPriority ? "true" : "false");
  }
});

// What a refusal means on this screen, where the fee is never typed by hand.
function simpleSendProblem(message){
  const m = String(message);
  if (/mempool is full/i.test(m))
    return "The network is busy right now: the wallet does not pay more on its own. Wait a few blocks, then try again.";
  if (/the fee is now/i.test(m))
    return "The fee changed after your review: nothing was sent. Check the new figures.";
  if (/FeeRateTooLow|fee rate|fee too low/i.test(m))
    return "The fee is too low for the network right now. Try again with the speed Fast.";
  return sendProblem(m);
}

function simpleProblemCard(title, message, nothingMoved){
  const m = String(message);
  const plain = simpleSendProblem(m);
  // Too many small coins at once: the remedy lives in the full mode.
  const gather = /consolidate/i.test(m)
    ? `<p><button type="button" class="s-ghost" data-full="send" data-gather="1">Gather my small coins</button></p>`
    : "";
  const moved = nothingMoved ? `<p>No funds have moved.</p>` : "";
  return html(`<div class="warn"><h3>${esc(title)}</h3><p>${esc(plain || m)}</p>${html(moved)}${html(gather)}
    ${html(plain ? `<p class="help">${esc("Technical detail: " + m)}</p>` : "")}</div>`);
}

function simpleSendReset(){
  sPrepared = null;
  document.getElementById("s-confirm").hidden = true;
  document.getElementById("s-send-form").hidden = false;
}

// The figures of the Send screen, written again when the language changes:
// the amount available, the review, and the placeholder of the amount.
let sAvail = null, sSendLang = null;

function paintSimpleSendFigures(){
  sSendLang = LANG;
  document.getElementById("s-amount").placeholder = LANG === "fr" ? "0,00000000" : "0.00000000";
  if (sAvail !== null) document.getElementById("s-avail").textContent = simpleExact(sAvail);
  if (sPrepared) paintSimpleRecap();
}

function paintSimpleRecap(){
  const p = sPrepared;
  const name = bookName(p.address);
  const total = p.units + p.fee;
  document.getElementById("s-recap").innerHTML =
      (name !== null
        ? `<div class="l"><span class="k">Contact</span><span class="v" translate="no">${esc(name)}</span></div>`
          + (bookTwin(p.address) ? `<div class="l warn-line"><span class="k">⚠</span><span class="v">This name looks like another contact's. Check the address character by character.</span></div>` : "")
        : "")
    + `<div class="l"><span class="k">Recipient</span><span class="v chunks" translate="no">${html(chunks(p.address, 8).map(g => `<span class="chunk">${esc(g)}</span>`).join(" "))}</span></div>`
    + (name === null
        ? `<div class="l warn-line"><span class="k">⚠</span><span class="v">Not in your contacts. Compare the whole address with the person, group by group: a program can replace a copied address with one that starts and ends the same.</span></div>`
        : "")
    + `<div class="l"><span class="k">Amount</span><span class="v">${esc(simpleExact(p.units))} Q21</span></div>`
    + `<div class="l"><span class="k">Fee</span><span class="v">${esc(simpleExact(p.fee))} Q21</span></div>`
    + `<div class="l total"><span class="k">Total debited</span><span class="v">${esc(simpleExact(total))} Q21</span></div>`
    + `<div class="l"><span class="k">Balance after</span><span class="v">${esc(simpleExact(p.spendable - total))} Q21</span></div>`;
}

async function simplePrepare(address, units){
  const ticket = holdRound;
  const out = document.getElementById("s-send-result");
  const priority = ["economy", "normal", "fast"].includes(sPriority) ? sPriority : "normal";
  const short = need => simpleProblemCard("Payment not prepared", "Insufficient funds: " +
    q21FromUnits(need) + " Q21 requested, " + q21FromUnits(spendable) + " Q21 spendable.");
  // The balance is read again now, not when the screen opened: a block may
  // have arrived in between. An amount above it is refused here, in the
  // words of the full mode, before the node is asked to choose coins.
  let spendable;
  try{
    spendable = sendableOf(await call("getbalance"));
  }catch(e){
    out.innerHTML = simpleProblemCard("Payment not prepared",
      "Could not read the balance again; payment stopped: " + e.message);
    return;
  }
  if (units > spendable){
    out.innerHTML = short(units);
    return;
  }
  let p;
  try{
    p = await call("preparesend", '{"address":' + JSON.stringify(address) +
      ',"units":' + units.toString() + ',"priority":"' + priority + '"}');
  }catch(e){
    // The network is full: the payment can be kept and leave later, if the
    // holder says yes. Any other refusal stays a refusal.
    if (holdWanted(e.message)){
      await holdOffer({destinations: [{address: address, units: units}], priority: priority, out: out,
                       mode: "simple", refusal: e.message, title: "Payment not prepared", kept: simpleHoldKept,
                       opener: document.getElementById("s-review"), round: ticket});
      return;
    }
    out.innerHTML = simpleProblemCard("Payment not prepared", e.message);
    return;
  }
  const fee = unitsOf(p.fee);
  const total = units + fee;
  if (total > spendable){
    out.innerHTML = short(total);
    return;
  }
  // The address the node read, written back in its standard form: the one
  // shown is the one paid.
  const to = String(p.address);
  sPrepared = {address: to, units: units, fee: fee, priority: priority, spendable: spendable};
  paintSimpleRecap();
  document.getElementById("s-send-form").hidden = true;
  document.getElementById("s-confirm").hidden = false;
  document.getElementById("s-confirm").scrollIntoView({block: "start"});
  document.getElementById("s-confirm-title").focus({preventScroll: true});
}

document.getElementById("s-send-form").addEventListener("submit", async ev => {
  ev.preventDefault();
  if (sSendBusy) return;
  const out = document.getElementById("s-send-result");
  out.innerHTML = "";
  const refuse = m => { out.innerHTML = simpleProblemCard("Payment not prepared", m); };
  const address = document.getElementById("s-to").value.trim();
  const units = unitsFromQ21(document.getElementById("s-amount").value);
  if (!address) return refuse("No recipient address.");
  if (units === null) return refuse("Invalid amount. Expected a number in Q21, with at most eight decimal places.");
  if (units <= 0n) return refuse("The amount must be greater than zero.");
  if (units < 10000n) return refuse("The minimum amount is 0.0001 Q21.");
  sSendBusy = true;
  clearTimeout(sToHistory);
  // Nothing in the form moves while the node chooses the coins: the review
  // must show what was typed when "Review" was pressed, and nothing else.
  const fields = Array.from(document.getElementById("s-send-form").elements);
  for (const f of fields) f.disabled = true;
  try{
    await simplePrepare(address, units);
  }finally{
    sSendBusy = false;
    for (const f of fields) f.disabled = false;
  }
});

document.getElementById("s-back").addEventListener("click", () => {
  if (sSendBusy) return;
  simpleSendReset();
  document.getElementById("s-amount").focus();
});

// After a payment, the History screen opens by itself, unless the person has
// already started another one.
let sToHistory = null;
for (const id of ["s-to", "s-amount"]){
  document.getElementById(id).addEventListener("input", () => clearTimeout(sToHistory));
}

document.getElementById("s-send-now").addEventListener("click", async () => {
  if (!sPrepared || sSendBusy) return;
  const ticket = holdRound;
  sSendBusy = true;
  const b = document.getElementById("s-send-now");
  const back = document.getElementById("s-back");
  b.disabled = true;
  back.disabled = true;
  b.textContent = "Sending…";
  const p = sPrepared;
  const out = document.getElementById("s-send-result");
  // The integers go out as digits, never through a `Number`. No fee is
  // written: the node computes it on the transaction it builds, at the speed
  // chosen, and the fee confirmed is the most it may take.
  const params = '{"address":' + JSON.stringify(p.address) +
                 ',"units":' + p.units.toString() +
                 ',"priority":"' + p.priority + '"' +
                 ',"max_fee":' + p.fee.toString() + '}';
  let r = null, failure = null;
  try{
    r = await call("sendtoaddress", params);
  }catch(e){
    failure = e;
  }finally{
    sSendBusy = false;
    b.disabled = false;
    back.disabled = false;
    b.textContent = "Send now";
  }
  simpleSendReset();
  if (failure){
    const m = String(failure.message);
    // No answer is not a refusal: the node may have sent the payment before
    // the connection dropped. Nothing is claimed either way.
    if (/the wallet does not answer|the wallet has stopped/i.test(m) || failure instanceof SyntaxError){
      out.innerHTML = html(`<div class="warn"><h3>Result unknown</h3><p>The wallet did not answer: the payment may have left. Look at History before sending again.</p></div>`);
      return;
    }
    if (/the fee is now/i.test(m)){
      // The fee rose between the review and the click: nothing was signed.
      // The figures are asked again and shown, never paid unseen; if the new
      // review fails, its own words stay.
      await simplePrepare(p.address, p.units);
      if (!document.getElementById("s-confirm").hidden) out.innerHTML = simpleProblemCard("Payment rejected", m, true);
      return;
    }
    // The network filled up between the review and the click: nothing was
    // signed, and the payment can be kept, if the holder says yes.
    if (holdWanted(m)){
      sSendBusy = true;
      try{
        await holdOffer({destinations: [{address: p.address, units: p.units}], priority: p.priority, out: out,
                         mode: "simple", refusal: m, title: "Payment rejected", kept: simpleHoldKept, round: ticket});
      }finally{
        sSendBusy = false;
      }
      return;
    }
    out.innerHTML = simpleProblemCard("Payment rejected", m, true);
    return;
  }
  // The payment has left. Nothing below may turn it into a refusal.
  document.getElementById("s-amount").value = "";
  document.getElementById("s-to").value = "";
  simpleWho();
  const waits = p.priority === "economy" || !!(r && r.may_wait);
  const feeRow = (r && r.fee)
    ? html(`<div class="l"><span class="k">Fee</span><span class="v">${esc(simpleExact(unitsOf(r.fee)))} Q21</span></div>`)
    : "";
  const link = (r && /^[0-9a-f]{64}$/.test(String(r.txid)))
    ? html(`<p><a class="flat" href="/#/tx/${esc(r.txid)}" target="_blank" rel="noopener">See it in the explorer</a></p>`)
    : "";
  out.innerHTML = html(`<div class="note"><h3>✓ Payment sent!</h3>
    <p>${esc(waits
      ? "It may wait a few blocks before it is confirmed. You will see it in History."
      : "It will be confirmed in about 2 minutes, at the next block. You will see it in History.")}</p>
    <div class="recap">
      <div class="l"><span class="k">Amount</span><span class="v">${esc(simpleExact(p.units))} Q21</span></div>
      ${render(raw(feeRow))}
    </div>
    ${render(raw(link))}
    ${html(offerToKeep(p.address))}</div>`);
  simpleSeenHeight = null;
  refresh();
  // As in the full mode, the person is taken to see the payment, now in the
  // list as pending; unless the page offers to keep a new contact, or a new
  // payment has started meanwhile.
  if (!offerToKeep(p.address)){
    clearTimeout(sToHistory);
    sToHistory = setTimeout(() => {
      if (MODE === "simple" && SCREEN === "send" && !sPrepared && !sSendBusy) showSimple("history");
    }, 1500);
  }
});

// A payment kept waiting is no longer a payment to prepare: the form is
// emptied, as after a send.
function simpleHoldKept(){
  simpleSendReset();
  document.getElementById("s-amount").value = "";
  document.getElementById("s-to").value = "";
  simpleWho();
}

// Saving a new contact, and gathering small coins, are done in the full
// mode: its forms already check everything, and they are not copied here.
document.getElementById("s-send-result").addEventListener("click", ev => {
  const k = ev.target.closest("[data-keep]");
  if (!k) return;
  setMode("full");
  show("send");
  openKeepForm(k.dataset.keep);
});

// --- Receive.
//
// The address shown is the one the full mode gives: the most recent one
// requested and not yet used to sign. If there is none, one is requested.
let sAddress = null, sReceiveRound = 0, sAsking = false;

async function simpleReceiveOpen(){
  const note = document.getElementById("s-receive-note");
  note.innerHTML = "";
  const round = ++sReceiveRound;
  try{
    const r = await call("listaddresses");
    // A "New address" pressed meanwhile has the last word.
    if (round !== sReceiveRound) return;
    const list = (Array.isArray(r) ? r : (r.addresses || [])).slice().reverse();
    const e = list.find(x => isShown(x) && !x.consumed);
    if (e){
      paintSimpleReceive(String(e.address), null);
    } else if (!sAsking){
      // None yet: one is requested, once, even if the screen opens twice.
      sAsking = true;
      try{
        const a = await call("getnewaddress");
        if (round === sReceiveRound) paintSimpleReceive(String(a.address), a);
      }finally{
        sAsking = false;
      }
    }
    listAddresses();
  }catch(err){
    if (round !== sReceiveRound) return;
    note.innerHTML = html(`<div class="warn"><h3>Address not created</h3><p>${esc(err.message)}</p></div>`);
  }
}

function paintSimpleReceive(address, fresh){
  sAddress = address;
  document.getElementById("s-addr").innerHTML =
    chunks(address, 8).map(g => `<span class="chunk">${esc(g)}</span>`).join("");
  const box = document.getElementById("s-qr");
  box.replaceChildren(qrSvg(address));
  document.getElementById("s-copy").disabled = false;
  document.getElementById("s-share").hidden = !navigator.share;
  // A scheme whose addresses serve once says so when one is created.
  document.getElementById("s-receive-note").innerHTML = (fresh && fresh.one_time)
    ? html(`<div class="warn"><h3>Single-use address</h3><p>${esc(fresh.warning)}</p></div>`)
    : "";
}

document.getElementById("s-copy").addEventListener("click", ev => {
  if (sAddress) copyText(sAddress, ev.currentTarget);
});

document.getElementById("s-share").addEventListener("click", async () => {
  if (!sAddress || !navigator.share) return;
  try{ await navigator.share({text: sAddress}); }catch(e){ /* closed by the person */ }
});

document.getElementById("s-new-address").addEventListener("click", async ev => {
  const b = ev.currentTarget;
  if (sAsking) return;
  b.disabled = true;
  sAsking = true;
  const round = ++sReceiveRound;
  try{
    const a = await call("getnewaddress");
    if (round === sReceiveRound) paintSimpleReceive(String(a.address), a);
    listAddresses();
  }catch(e){
    document.getElementById("s-receive-note").innerHTML =
      html(`<div class="warn"><h3>Address not created</h3><p>${esc(e.message)}</p></div>`);
  }finally{
    sAsking = false;
    b.disabled = false;
  }
});

// --- History.
//
// The node filters by kind before its limit, as for the Activity tab: with a
// hundred rewards in a row, "Sent" still shows the payments sent.
let sKind = "all", sLimit = 20, sHistoryRound = 0;
let sHistory = null, sHistoryLang = null;

// Each load is numbered, and only the answer to the newest one is shown: a
// filter clicked while a list is on its way must not show the old list.
async function simpleHistoryLoad(reset){
  if (reset) sLimit = 20;
  const round = ++sHistoryRound;
  const kind = ["all", "send", "receive", "mining"].includes(sKind) ? sKind : "all";
  const limit = sLimit;
  try{
    const h = await call("listtransactions", '{"limit":' + limit + ',"kind":"' + kind + '"}');
    if (round !== sHistoryRound) return;
    sHistory = h;
    paintSimpleHistory(h, limit);
  }catch(e){
    if (round !== sHistoryRound) return;
    document.getElementById("s-history-list").innerHTML = html(`<p class="help">${esc(e.message)}</p>`);
  }
}

function setSimpleKind(k){
  sKind = ["all", "send", "receive", "mining"].includes(k) ? k : "all";
  for (const x of document.querySelectorAll("#s-kinds button[data-k]")){
    x.setAttribute("aria-pressed", x.dataset.k === sKind ? "true" : "false");
  }
}

function paintSimpleHistory(h, limit){
  sHistoryLang = LANG;
  const zone = document.getElementById("s-history-list");
  const list = Array.isArray(h.movements) ? h.movements : [];
  const notes = (Number(h.unreadable_blocks) > 0
      ? html(`<p class="help">Some blocks could not be read: the full mode says what to do.</p>`)
      : (h.complete_history === false
        ? html(`<p class="help">Only recent movements are shown. Older ones are not lost: they are in your balance.</p>`)
        : ""));
  zone.innerHTML = list.length
    ? list.map(m => simpleMoveRow(m, true)).join("") + notes
    : html(`<p class="help">${esc(sKind === "all" ? "Nothing yet. Press the button to mine, or receive Q21." : "Nothing of this kind yet.")}</p>`) + notes;
  const asked = limit || sLimit;
  document.getElementById("s-more").hidden = list.length < asked || asked >= 2000;
}

document.getElementById("s-kinds").addEventListener("click", ev => {
  const b = ev.target.closest("button[data-k]");
  if (!b) return;
  setSimpleKind(b.dataset.k);
  // The list of the filter before leaves the screen at once.
  sHistory = null;
  document.getElementById("s-history-list").innerHTML = html(`<p class="help">Loading…</p>`);
  document.getElementById("s-more").hidden = true;
  simpleHistoryLoad(true);
});

document.getElementById("s-more").addEventListener("click", () => {
  sLimit = Math.min(sLimit * 3, 2000);
  simpleHistoryLoad(false);
});

// --- The QR code of an address, drawn here.
//
// Model 2, byte mode, error correction level M, versions 1 to 10: an address
// fits in version 4 or 5. Written from the rules of ISO/IEC 18004; the lab
// compared its output bit by bit with an independent encoder and read it
// back with an independent decoder. Nothing is loaded to draw it.
function qrMatrix(text){
  const bytes = Array.from(new TextEncoder().encode(String(text)));
  const ECC = [0, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26];
  const BLOCKS = [0, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5];
  const rawModules = v => {
    let r = (16 * v + 128) * v + 64;
    if (v >= 2){ const n = Math.floor(v / 7) + 2; r -= (25 * n - 10) * n - 55; if (v >= 7) r -= 36; }
    return r;
  };
  const dataCodewords = v => Math.floor(rawModules(v) / 8) - ECC[v] * BLOCKS[v];
  let ver = 1;
  while (ver <= 10 && 4 + (ver < 10 ? 8 : 16) + bytes.length * 8 > dataCodewords(ver) * 8) ver++;
  if (ver > 10) throw new Error("too long for a QR code");
  // The bit stream: mode, length, data, terminator, padding.
  const bits = [];
  const put = (val, len) => { for (let i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1); };
  put(4, 4);
  put(bytes.length, ver < 10 ? 8 : 16);
  for (const b of bytes) put(b, 8);
  const cap = dataCodewords(ver) * 8;
  put(0, Math.min(4, cap - bits.length));
  while (bits.length % 8) bits.push(0);
  for (let pad = 0xEC; bits.length < cap; pad ^= 0xEC ^ 0x11) put(pad, 8);
  const data = [];
  for (let i = 0; i < bits.length; i += 8){
    let b = 0;
    for (let j = 0; j < 8; j++) b = (b << 1) | bits[i + j];
    data.push(b);
  }
  // Reed-Solomon over GF(256), polynomial 0x11D.
  const EXP = new Array(512), LOG = new Array(256);
  for (let i = 0, x = 1; i < 255; i++){ EXP[i] = x; LOG[x] = i; x <<= 1; if (x & 256) x ^= 0x11D; }
  for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];
  const mul = (a, b) => (a && b) ? EXP[LOG[a] + LOG[b]] : 0;
  const degree = ECC[ver];
  let gen = [1];
  for (let i = 0; i < degree; i++){
    const next = new Array(gen.length + 1).fill(0);
    for (let j = 0; j < gen.length; j++){ next[j] ^= gen[j]; next[j + 1] ^= mul(gen[j], EXP[i]); }
    gen = next;
  }
  const remainder = msg => {
    const res = new Array(degree).fill(0);
    for (const m of msg){
      const f = m ^ res.shift();
      res.push(0);
      for (let j = 0; j < degree; j++) res[j] ^= mul(gen[j + 1], f);
    }
    return res;
  };
  // The blocks, short ones first; data then correction, interleaved.
  const nb = BLOCKS[ver], total = Math.floor(rawModules(ver) / 8);
  const shortLen = Math.floor(total / nb) - degree, longCount = total % nb;
  const blocks = [];
  for (let i = 0, k = 0; i < nb; i++){
    const len = shortLen + (i >= nb - longCount ? 1 : 0);
    const d = data.slice(k, k + len);
    k += len;
    blocks.push({d: d, e: remainder(d)});
  }
  const words = [];
  for (let i = 0; i <= shortLen; i++) for (const b of blocks) if (i < b.d.length) words.push(b.d[i]);
  for (let i = 0; i < degree; i++) for (const b of blocks) words.push(b.e[i]);
  // The grid and its fixed patterns.
  const size = ver * 4 + 17;
  const mod = Array.from({length: size}, () => new Array(size).fill(false));
  const fixed = Array.from({length: size}, () => new Array(size).fill(false));
  const set = (x, y, dark) => { mod[y][x] = dark; fixed[y][x] = true; };
  for (let i = 0; i < size; i++){ set(6, i, i % 2 === 0); set(i, 6, i % 2 === 0); }
  const finder = (cx, cy) => {
    for (let dy = -4; dy <= 4; dy++) for (let dx = -4; dx <= 4; dx++){
      const x = cx + dx, y = cy + dy;
      if (x < 0 || y < 0 || x >= size || y >= size) continue;
      const d = Math.max(Math.abs(dx), Math.abs(dy));
      set(x, y, d !== 2 && d !== 4);
    }
  };
  finder(3, 3); finder(size - 4, 3); finder(3, size - 4);
  if (ver >= 2){
    const n = Math.floor(ver / 7) + 2;
    const step = Math.ceil((ver * 4 + 4) / (n * 2 - 2)) * 2;
    const pos = [6];
    for (let p = size - 7; pos.length < n; p -= step) pos.splice(1, 0, p);
    for (const ay of pos) for (const ax of pos){
      if ((ax === 6 && ay === 6) || (ax === 6 && ay === size - 7) || (ax === size - 7 && ay === 6)) continue;
      for (let dy = -2; dy <= 2; dy++) for (let dx = -2; dx <= 2; dx++)
        set(ax + dx, ay + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
    }
  }
  const drawFormat = mask => {
    let rem = mask;
    for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
    const f = ((mask << 10) | rem) ^ 0x5412;
    const bit = i => ((f >>> i) & 1) === 1;
    for (let i = 0; i <= 5; i++) set(8, i, bit(i));
    set(8, 7, bit(6)); set(8, 8, bit(7)); set(7, 8, bit(8));
    for (let i = 9; i < 15; i++) set(14 - i, 8, bit(i));
    for (let i = 0; i < 8; i++) set(size - 1 - i, 8, bit(i));
    for (let i = 8; i < 15; i++) set(8, size - 15 + i, bit(i));
    set(8, size - 8, true);
  };
  drawFormat(0);
  if (ver >= 7){
    let rem = ver;
    for (let i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >>> 11) * 0x1F25);
    const v = (ver << 12) | rem;
    for (let i = 0; i < 18; i++){
      const b = ((v >>> i) & 1) === 1, a = size - 11 + i % 3, c = Math.floor(i / 3);
      set(a, c, b); set(c, a, b);
    }
  }
  // The data in the zigzag, two columns at a time, from the bottom right.
  let i = 0;
  const all = words.length * 8;
  for (let right = size - 1; right >= 1; right -= 2){
    if (right === 6) right = 5;
    for (let vert = 0; vert < size; vert++){
      for (let j = 0; j < 2; j++){
        const x = right - j, up = ((right + 1) & 2) === 0;
        const y = up ? size - 1 - vert : vert;
        if (!fixed[y][x] && i < all){
          mod[y][x] = ((words[i >>> 3] >>> (7 - (i & 7))) & 1) === 1;
          i++;
        }
      }
    }
  }
  const MASKS = [
    (x, y) => (x + y) % 2 === 0, (x, y) => y % 2 === 0, (x, y) => x % 3 === 0,
    (x, y) => (x + y) % 3 === 0, (x, y) => (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0,
    (x, y) => x * y % 2 + x * y % 3 === 0, (x, y) => (x * y % 2 + x * y % 3) % 2 === 0,
    (x, y) => ((x + y) % 2 + x * y % 3) % 2 === 0
  ];
  const applyMask = m => {
    for (let y = 0; y < size; y++) for (let x = 0; x < size; x++)
      if (!fixed[y][x] && MASKS[m](x, y)) mod[y][x] = !mod[y][x];
  };
  const penalty = () => {
    let p = 0;
    const lines = get => {
      for (let a = 0; a < size; a++){
        let run = 1;
        for (let b = 1; b <= size; b++){
          if (b < size && get(a, b) === get(a, b - 1)) run++;
          else { if (run >= 5) p += run - 2; run = 1; }
        }
        for (let b = 0; b + 10 < size; b++){
          let t = "";
          for (let k = 0; k < 11; k++) t += get(a, b + k) ? "1" : "0";
          if (t === "10111010000" || t === "00001011101") p += 40;
        }
      }
    };
    lines((a, b) => mod[a][b]);
    lines((a, b) => mod[b][a]);
    for (let y = 0; y + 1 < size; y++) for (let x = 0; x + 1 < size; x++){
      const c = mod[y][x];
      if (c === mod[y][x + 1] && c === mod[y + 1][x] && c === mod[y + 1][x + 1]) p += 3;
    }
    let dark = 0;
    for (const row of mod) for (const c of row) if (c) dark++;
    p += Math.floor(Math.abs(dark * 20 - size * size * 10) / (size * size)) * 10;
    return p;
  };
  let best = 0, bestScore = Infinity;
  for (let m = 0; m < 8; m++){
    applyMask(m); drawFormat(m);
    const sc = penalty();
    if (sc < bestScore){ bestScore = sc; best = m; }
    applyMask(m);
  }
  applyMask(best); drawFormat(best);
  return mod;
}

// The code as a picture: dark squares on a light ground, with the quiet zone
// of four modules that readers need. Built element by element: no markup is
// assembled from the address.
function qrSvg(text){
  const m = qrMatrix(text);
  const n = m.length, q = 4, side = n + 2 * q;
  let d = "";
  for (let y = 0; y < n; y++){
    let x = 0;
    while (x < n){
      if (!m[y][x]){ x++; continue; }
      let run = 1;
      while (x + run < n && m[y][x + run]) run++;
      d += "M" + (x + q) + " " + (y + q) + "h" + run + "v1h-" + run + "z";
      x += run;
    }
  }
  // The namespace of the logo drawn in the page: the page writes no web
  // address, not even this one, which loads nothing.
  const ns = document.getElementById("q21-logo").namespaceURI;
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", "0 0 " + side + " " + side);
  svg.setAttribute("shape-rendering", "crispEdges");
  svg.setAttribute("aria-hidden", "true");
  const ground = document.createElementNS(ns, "rect");
  ground.setAttribute("width", String(side));
  ground.setAttribute("height", String(side));
  ground.setAttribute("fill", "#f4fbf7");
  const marks = document.createElementNS(ns, "path");
  marks.setAttribute("d", d);
  marks.setAttribute("fill", "#07140c");
  svg.append(ground, marks);
  return svg;
}

// The rate moves every second or two while mining: the simple mode follows
// it as the Mine tab does, and only while the page is in view.
setInterval(() => {
  if (MODE === "simple" && !document.hidden) simpleTick();
}, 2000);
setMode("simple");


// ---------------------------------------------------------------------------
// Payment channels
// ---------------------------------------------------------------------------
//
// A channel sets part of the balance aside with one peer, in one transaction
// on the chain; payments then go back and forth between the two at once, and
// only the final balances return to the chain. The node runs the whole
// protocol: this view shows its channels, and asks it to open, pay and close.
// Each of those three moves funds, so each goes through a confirmation, like
// a send.
//
// `channellist` gives its amounts as plain integers of units. They go through
// `BigInt`, never through a float, and leave the page as digits.

// The phases the node reports, and the words this page shows for them.
const CHANNEL_PHASES = {
  opening: "opening",
  funded: "waiting for confirmations",
  open: "open",
  closing: "closing",
  forcing: "funds returning after a delay",
  penalised: "closed: the peer cheated and lost its share",
  closed: "closed"
};

// A channel id is 64 hex digits; nothing else goes back to the node as one.
const CHANNEL_ID = /^[0-9a-f]{64}$/;

let channelLoading = false;
// When the private-channel page last read whether this wallet can be called.
let reachRead = 0;

function paintChannelReach(info){
  const p = document.getElementById("channel-reach");
  if (!p) return;
  const words = reachWords(info);
  p.textContent = words;
  p.hidden = !words;
}
let channelBusy = false;
let channelList = [];
let channelPeers = [];
let channelInfo = null;
let channelTerms = null;
let channelSpendable = null;
let preparedOpen = null;
let preparedChannel = null;
let openNoted = 0;

// What the panel on the right shows: a contact, or — for a peer that is not
// one — a channel picked in the list of all channels.
let selectedOwner = null;
let selectedChannel = null;
let panelKey = null;
let historyKey = null;
let noteTimer = null;

function channelUnits(v){
  try { return unitsOf(v); } catch (e) { return null; }
}

function channelAmount(v){
  const u = channelUnits(v);
  return u === null ? "—" : q21FromUnits(u);
}

// An amount as people read it: at least two decimals, no trailing zeros
// beyond — 2.00, 0.0005, 0.12345678. Exact: the digits are only cut, never
// rounded.
function shortQ21(u){
  return q21FromUnits(u).replace(/0{1,6}$/, "");
}

// What can be paid from a channel: ours for good, plus what has arrived and
// is not final yet — the node lets both leave — less what the side that
// opened the channel keeps to close it alone (the node says it, 0.5.5).
function channelSendable(ch){
  const s = channelUnits(ch.sendable);
  if (s !== null) return s;
  const a = channelUnits(ch.local_balance), b = channelUnits(ch.pending_incoming);
  return (a === null ? 0n : a) + (b === null ? 0n : b);
}

// What is ours in the channel, the close reserve included: what comes back
// at a close agreed by both.
function channelOwned(ch){
  const a = channelUnits(ch.local_balance), b = channelUnits(ch.pending_incoming);
  return (a === null ? 0n : a) + (b === null ? 0n : b);
}

// What the other side can pay us, less its own close reserve.
function channelReceivable(ch){
  const s = channelUnits(ch.remote_sendable);
  if (s !== null) return s;
  return channelUnits(ch.remote_balance) || 0n;
}

// What payments move between the two sides: the capacity, less what the
// side that opened the channel keeps to close it alone.
function channelUsable(ch){
  const cap = channelUnits(ch.capacity) || 0n;
  const keep = channelUnits(ch.funder_reserve) || 0n;
  return cap > keep ? cap - keep : 0n;
}

// What the side that opens a channel keeps in it to close it alone: added on
// top of the amount typed, so that the amount typed is what can be sent.
function closeReserve(){
  return channelTerms && channelTerms.close_reserve ? unitsOf(channelTerms.close_reserve) : 0n;
}

// What a refusal of the node means for the person in front of the page.
// A message not listed here is shown as it is.
function channelProblem(message){
  const m = String(message);
  if (/shutting down/i.test(m))
    return "The wallet is shutting down: nothing new leaves it. Try again once it has restarted.";
  if (/regtest only|not active/i.test(m))
    return "Payment channels are not active on this network yet.";
  if (/cannot receive a cooperative close/i.test(m))
    return "This wallet signs with a different signature than the default one: a closing agreed with the other side would pay it an address it cannot spend. Close the channel alone: your share comes back to your identity address, where a button brings it back to your balance.";
  if (/channels need a wallet on/i.test(m))
    return "This wallet signs with a different signature than the default one, and payment channels need the default one. To open channels, create a new wallet with the default signature.";
  if (/does not run payment channels|unknown method/i.test(m))
    return "This node does not run payment channels.";
  if (/without proving it/i.test(m))
    return "The other side said this copy is older, without proving it. Close alone only if this wallet was not restored from a backup.";
  if (/run an older copy of the channel/i.test(m))
    return "The other side seems to run an older copy of the channel. Close alone only if this wallet was not restored from a backup.";
  if (/older than your contact|restored from a backup/i.test(m))
    return "This copy of the wallet is older than the channel: nothing can be paid or closed from it. The other side closes the channel, and your share comes back by itself.";
  if (/once the closing fee is paid, would be/i.test(m))
    return "Once the closing fee is paid, your share of this channel would be too small for the chain to keep, and would be lost. Let the other side close it.";
  if (/cannot pay the closing fee/i.test(m))
    return "Your share of this channel is too small to pay the closing fee. Let the other side close it, or close it without the other side.";
  if (/addition to this channel can no longer happen/i.test(m))
    return "This addition can no longer happen: a coin it was to add was spent elsewhere. Close the channel without the other side: your share comes back after the channel's delay.";
  if (/coins are being added/i.test(m))
    return "Coins are being added to this channel: payments and closes resume once the addition is buried in the chain, a few blocks.";
  if (/last addition to this channel is still being buried/i.test(m))
    return "The last addition to this channel is still being secured: you can add again in about a day. Payments go on meanwhile.";
  if (/does not take additions/i.test(m))
    return "The other side's wallet cannot take an addition yet: it needs version 0.5.5 or later.";
  if (/payment at the same moment/i.test(m))
    return "The other side made a payment at the same moment, which went first. Nothing was added: add again.";
  if (/still settling/i.test(m))
    return "A payment is still settling in this channel. Try again in a few seconds.";
  if (/already in flight/i.test(m))
    return "A payment is already in flight in this channel. Wait a few seconds for it to settle, then pay again.";
  if (/to close it alone/i.test(m))
    return "The side that opened the channel keeps a tiny amount in it to be able to close it alone: send a little less.";
  if (/BadBalances|bad balances/i.test(m))
    return "Amount too high: send at most what “You can send” shows.";
  if (/insufficient channel balance/i.test(m))
    return "Your balance in this channel is too low for this amount.";
  if (/insufficient/i.test(m))
    return "Your available balance is too low for this channel and its funding fee.";
  if (/resynchronized/i.test(m))
    return "This channel is reconnecting to its peer. Try again in a few seconds.";
  if (/not connected|disconnected|channel-capable peer|does not support payment channels/i.test(m))
    return "The other side is not reachable right now: its wallet must be open and connected. Nothing was sent; pay again once it is back.";
  if (/channel not open/i.test(m))
    return "This channel is not open: it can no longer carry payments.";
  if (/funding is no longer confirmed/i.test(m))
    return "The chain was reorganized and this channel's funding must confirm again. Nothing is lost: payments resume by themselves once it does, usually within a few blocks.";
  if (/many recent channels with this contact/i.test(m))
    return "You already have many recent channels with this contact. Closed channels stay watched for about a day for your safety; you can open a new one tomorrow.";
  if (/too many/i.test(m))
    return "The node already has as many channels in progress as it allows. Wait for one to open, or close one.";
  if (/unknown channel/i.test(m))
    return "This channel no longer exists on the node.";
  if (/the fee is now/i.test(m))
    return "The network fee rose since you confirmed it: nothing was sent. Check the new fee, then confirm again.";
  if (/failed to fetch|networkerror|load failed/i.test(m))
    return "Could not reach the node. Is the wallet still running?";
  return null;
}

// A refusal: what it means, then the node's own words for whoever needs
// them.
function channelRefusal(title, e, tail){
  const m = String(e && e.message !== undefined ? e.message : e);
  const plain = channelProblem(m);
  const words = plain ? `<p class="help">${esc("Technical detail: " + m)}</p>` : "";
  return `<div class="warn"><h3>${esc(title)}</h3><p>${esc(plain || m)}</p>${html(words)}${html(tail || "")}</div>`;
}

// The one message of the panel. Each replaces the one before; a success
// leaves by itself after a few seconds, a refusal stays until the next step.
function channelNote(markup, kind){
  const zone = document.getElementById("channel-note");
  clearTimeout(noteTimer);
  zone.innerHTML = markup || "";
  if (markup && kind === "ok") noteTimer = setTimeout(() => { zone.innerHTML = ""; }, 8000);
  if (markup) zone.scrollIntoView({block: "nearest"});
}

function channelAction(markup){
  document.getElementById("channel-action").innerHTML = markup || "";
}

// Not active yet: when, in blocks and in time. A null height (mainnet) means
// none is scheduled, and so would a height a Number cannot hold exactly:
// announcing it would announce a date that does not exist.
function paintChannelStatus(st){
  const zone = document.getElementById("channel-state");
  const body = document.getElementById("channel-zone");
  if (st && st.active === true){
    zone.innerHTML = "";
    body.hidden = false;
    return true;
  }
  body.hidden = true;
  const h = st && st.activation_height != null ? Number(st.activation_height) : NaN;
  const left = st && st.blocks_remaining != null ? Number(st.blocks_remaining) : NaN;
  const when = Number.isSafeInteger(h) && Number.isSafeInteger(left)
    ? `<p>${esc("Channels activate at block " + h.toLocaleString(q21Locale()) + ".")}</p>
       <p>${esc(left.toLocaleString(q21Locale()) + " block(s) remain, " + aboutSeconds(st.eta_seconds) + ".")}</p>`
    : `<p>No activation block has been set for this network yet.</p>`;
  zone.innerHTML = `<div class="card"><h3>Payment channels are not active yet</h3>${html(when)}
    <p class="help">Nothing to do until then: this tab offers channels by itself once they are active.</p></div>`;
  return false;
}

// The value `channelopen` receives for a peer: the node id its channel
// session authenticated, which survives a reconnection. What a peer announces
// of itself is never used.
function channelPeerKey(p){
  return String(p.channel_session || "");
}

// A peer a channel can be opened with: its channel session is established,
// so that the node id shown is the one it proved. That alone counts: a link
// opened before the activation carries no capability flag, yet its session
// comes up once channels open.
function channelSessionPeer(p){
  return CHANNEL_ID.test(channelPeerKey(p));
}

function peerOf(ch){
  return channelPeers.find(p => String(p.id) === String(ch.peer)) || null;
}

// The identity address a channel's peer proved: kept by the node with the
// channel, so that it names the contact while the peer is offline too.
function channelOwner(ch){
  const kept = String(ch.peer_owner || "");
  if (OWNER_HEX.test(kept)) return kept;
  const p = peerOf(ch);
  return p && p.channel_owner ? String(p.channel_owner) : "";
}

function contactOfChannel(ch){
  const o = channelOwner(ch);
  return o ? contactOf(o) : null;
}

function channelPeerText(ch){
  const c = contactOfChannel(ch);
  if (c) return String(c.label);
  const p = peerOf(ch);
  return p ? peerPlace(String(p.address), p.outbound) : "not connected";
}

// The same, as markup: a contact's name is never translated.
function channelPeerHtml(ch){
  const c = contactOfChannel(ch);
  return c ? `<span translate="no">${esc(c.label)}</span>` : esc(channelPeerText(ch));
}

// Whether the peer of a channel is a contact verified by words read aloud.
function channelPeerVerified(ch){
  const c = contactOfChannel(ch);
  return !!(c && c.verified);
}

function channelById(cid){
  return channelList.find(ch => String(ch.channel_id) === cid) || null;
}

// The delay of a close without the other side: the channel's own, else the
// node's default.
function channelDelayText(ch){
  const d = ch && ch.delay != null ? Number(ch.delay) : channelTerms ? Number(channelTerms.delay_blocks) : NaN;
  if (!Number.isSafeInteger(d) || d <= 0) return "If the peer disappears, your funds stay recoverable: closing without it returns them after a delay.";
  return "If the peer disappears, your funds stay recoverable: closing without it returns them after a delay of " +
    d + " blocks, " + blocksDuration(d, channelInfo) + ".";
}

function channelDepthText(){
  const n = channelTerms ? Number(channelTerms.funding_depth) || 1 : 1;
  return "The other side is setting up the channel. Its funding transaction then waits for " + n +
    " confirmation(s), " + blocksDuration(n, channelInfo) + ": this panel shows the channel open once they are in.";
}

function paintCapacityHelp(){
  const help = document.getElementById("channel-capacity-help");
  const least = document.getElementById("channel-minimum-help");
  if (!channelTerms || channelSpendable === null){
    help.textContent = "";
    least.textContent = "";
    return;
  }
  let most = channelSpendable - unitsOf(channelTerms.open_fee) - closeReserve();
  if (most > unitsOf(channelTerms.max_capacity)) most = unitsOf(channelTerms.max_capacity);
  if (most < 0n) most = 0n;
  help.textContent = "You can lock up to " + q21FromUnits(most) +
    " Q21: your available balance, less the funding fee of " + channelTerms.open_fee.q21 + " Q21.";
  least.textContent = "The smallest channel holds " + channelTerms.min_capacity.q21 + " Q21.";
}

// What an amount typed in the open form costs, as it is typed: set aside,
// the fee of the funding, when it is ready.
function paintOpenPreview(){
  const box = document.getElementById("channel-open-preview");
  const amount = unitsFromQ21(document.getElementById("channel-capacity-field").value);
  if (!channelTerms || amount === null || amount <= 0n){
    box.hidden = true;
    box.innerHTML = "";
    return;
  }
  const n = Number(channelTerms.funding_depth) || 1;
  box.hidden = false;
  box.innerHTML =
      `<div class="l"><span class="k">Set aside</span><span class="v">${esc(q21FromUnits(amount))} Q21</span></div>`
    + html(closeReserve() > 0n ? `<div class="l"><span class="k">Kept to close it alone, comes back to you</span><span class="v">${esc(q21FromUnits(closeReserve()))} Q21</span></div>` : "")
    + `<div class="l"><span class="k">Opening fee</span><span class="v">${esc(channelTerms.open_fee.q21)} Q21</span></div>`
    + html(channelTerms.open_fee_at_most ? `<div class="l"><span class="k">Most it could be, if a tiny leftover can't be returned</span><span class="v">${esc(channelTerms.open_fee_at_most.q21)} Q21</span></div>` : "")
    + `<div class="l"><span class="k">Ready after</span><span class="v">${esc(n + " block(s), " + blocksDuration(n, channelInfo))}</span></div>`;
}

// The most an opening or an addition may pay, as the node announced it and
// the page showed it: the node refuses to go past it (0.5.11).
function maxFeeField(){
  const most = channelTerms && channelTerms.open_fee_at_most ? channelUnits(channelTerms.open_fee_at_most) : null;
  return most === null ? "" : ',"max_fee":' + most.toString();
}

// A close whose last transaction is buried to the funding depth: the funds
// are back in the wallets. The node keeps watching it up to the settle depth
// (721 blocks off regtest), out of sight: nothing is left to do or to wait
// for on this side.
function closeDone(ch){
  const at = ch.close_height == null ? NaN : Number(ch.close_height);
  const tip = lastHeight !== null ? Number(lastHeight) : (channelInfo ? Number(channelInfo.height) : NaN);
  const depth = Number(ch.funding_depth) || 6;
  return Number.isSafeInteger(at) && Number.isSafeInteger(tip) && tip - at + 1 >= depth;
}

// How far a close is: the blocks over its transaction, out of the depth at
// which its funds are back. Our own commitment holds our side for the delay:
// then it is the blocks since it confirmed, out of the delay.
// Where the funding of an opening channel stands: its confirmations, out of
// the depth it waits for.
function openProgress(ch){
  const depth = Number(ch.funding_depth) || 6;
  const at = ch.funding_height == null ? NaN : Number(ch.funding_height);
  const tip = lastHeight !== null ? Number(lastHeight) : (channelInfo ? Number(channelInfo.height) : NaN);
  let n = Number.isSafeInteger(at) && Number.isSafeInteger(tip) ? tip - at + 1 : 0;
  if (n < 0) n = 0;
  if (n > depth) n = depth;
  return [n, depth];
}

// A close alone waiting out its safety delay: the blocks still to wait before
// our share can come back, or null when the channel is not in that wait.
function releaseLeft(ch){
  if (String(ch.phase) !== "forcing" || ch.close_height != null) return null;
  const release = ch.release_height == null ? NaN : Number(ch.release_height);
  const tip = lastHeight !== null ? Number(lastHeight) : (channelInfo ? Number(channelInfo.height) : NaN);
  if (!Number.isSafeInteger(release) || !Number.isSafeInteger(tip)) return null;
  return Math.max(0, release - tip);
}

function closeProgress(ch){
  const tipNow = lastHeight !== null ? Number(lastHeight) : (channelInfo ? Number(channelInfo.height) : NaN);
  const release = ch.release_height == null ? NaN : Number(ch.release_height);
  const delay = Number(ch.delay);
  if (ch.close_height == null && Number.isSafeInteger(release) && Number.isSafeInteger(delay) && delay > 0 && Number.isSafeInteger(tipNow)){
    let d = tipNow - (release - delay);
    if (d < 0) d = 0;
    if (d > delay) d = delay;
    return [d, delay];
  }
  const depth = Number(ch.funding_depth) || 6;
  const at = ch.close_height == null ? NaN : Number(ch.close_height);
  const tip = lastHeight !== null ? Number(lastHeight) : (channelInfo ? Number(channelInfo.height) : NaN);
  let n = Number.isSafeInteger(at) && Number.isSafeInteger(tip) ? tip - at + 1 : 0;
  if (n < 0) n = 0;
  if (n > depth) n = depth;
  return [n, depth];
}

function channelState(ch){
  const phase = String(ch.phase);
  const word = CHANNEL_PHASES[phase] || phase;
  // An older copy of the channel: whatever its phase says, it cannot be used.
  if (ch.behind === true && phase !== "closed" && !closeDone(ch))
    return `<span class="badge pending">older copy</span>`;
  if (phase !== "closed" && phase !== "penalised" && closeDone(ch))
    return `<span class="badge gray">closed · funds returned</span>`;
  if (phase === "open" && ch.splice)
    return `<span class="badge pending">${render(spinner())} adding Q21</span>`;
  if (phase === "open" && ch.in_flight)
    return `<span class="badge pending">${render(spinner())} payment settling</span>`;
  if (phase === "open") return `<span class="badge">${esc(word)}</span>`;
  // A penalty broadcast is not a penalty confirmed: until it is buried, the
  // funds are still at stake and the badge keeps turning.
  if (phase === "closed" || (phase === "penalised" && closeDone(ch)))
    return `<span class="badge gray">${esc(word)}</span>`;
  return `<span class="badge pending">${render(spinner())} ${esc(word)}</span>`;
}

// A channel that is over: closed, or whose closing (a penalty included) is
// buried deep enough that its funds are back. It leaves the panel for the
// archives. A penalty only broadcast stays: its funds are still at stake.
function channelDone(ch){
  return String(ch.phase) === "closed" || closeDone(ch);
}

// Who a channel is with, as markup: a contact's name, else where the peer is.
function channelWho(ch){
  const p = peerOf(ch);
  const c = contactOfChannel(ch);
  return c
    ? `<span class="full" translate="no">${esc(c.label)}</span><span class="id">${html(contactMark(c))}</span>`
    : p
    ? `<span class="full">${esc(peerPlace(String(p.address), p.outbound))}</span><span class="id">${trunc(p.channel_session, 8)}</span>`
    : `<span class="badge gray">not connected</span>`;
}

// Every channel in use, folded under the panel: the only place a channel
// with a peer who is not a contact shows. A row's buttons bring it into the
// panel.
function paintChannels(){
  const tbody = document.getElementById("channel-rows");
  const live = channelList.filter(ch => !channelDone(ch));
  // Folded away while every channel is the one its contact's panel shows. A
  // channel with a peer who is not a contact shows only here, and so does a
  // second one with the same contact: one still closing while a new one is
  // open stayed out of sight (user report, 0.6.0 deployment).
  const unseen = live.filter(ch => { const c = contactOfChannel(ch); return !c || contactLink(c) !== ch; });
  const all = document.getElementById("channel-all");
  all.hidden = !unseen.length;
  document.getElementById("channel-all-count").textContent = String(live.length);
  tbody.innerHTML = live.map(ch => {
    const cid = String(ch.channel_id);
    const phase = String(ch.phase);
    const pay = phase === "open" && !ch.behind && !ch.splice
      ? `<button type="button" class="flat" data-pay="${esc(cid)}">Pay</button>` : "";
    const close = !ch.behind && !ch.splice && (phase === "open" || (phase === "closing" && !closeDone(ch)))
      ? `<button type="button" class="flat" data-close="${esc(cid)}">Close</button>` : "";
    const show = !pay && !close
      ? `<button type="button" class="flat" data-show-channel="${esc(cid)}">Show</button>` : "";
    const actions = CHANNEL_ID.test(cid) && (pay || close || show)
      ? `<span class="row-actions">${html(pay)}${html(close)}${html(show)}</span>` : "";
    const arriving = channelUnits(ch.pending_incoming);
    const comes = arriving !== null && arriving > 0n;
    // The same figures as the panel: what can really be sent, without the
    // close reserve the opener keeps. "Arriving" is shown apart, so it is
    // taken out of what we can send here.
    const send = channelSendable(ch) - (comes ? arriving : 0n);
    return `
      <tr>
        <td class="peer">${html(channelWho(ch))}<span class="state">${html(channelState(ch))}</span>${html(actions)}</td>
        <td>${esc(q21FromUnits(send > 0n ? send : 0n))}</td>
        <td${html(comes ? ' class="plus"' : '')}>${esc(comes ? "+ " + q21FromUnits(arriving) : "—")}</td>
        <td>${esc(q21FromUnits(channelReceivable(ch)))}</td>
        <td>${esc(q21FromUnits(channelUsable(ch)))}</td>
      </tr>`;
  }).join("");
}

async function loadChannels(){
  // Two overlapping rounds would paint twice, the older one last.
  if (channelLoading) return;
  channelLoading = true;
  try{
    if (!paintChannelStatus(await call("channelstatus"))) return;
    const [list, peers, balance] = await Promise.all([
      call("channellist"), call("getpeers"), call("getbalance")
    ]);
    // The terms are constants of the node: read once.
    if (!channelInfo){
      channelInfo = await call("getinfo");
      channelTerms = channelInfo.channel_terms || null;
    }
    // Whether contacts can call this wallet, read again every half minute.
    if (Date.now() - reachRead > 30000){
      reachRead = Date.now();
      try{ paintChannelReach(await call("getinfo")); }catch(e){ /* not essential */ }
    }
    channelList = Array.isArray(list) ? list : [];
    channelPeers = (peers && Array.isArray(peers.peers)) ? peers.peers : [];
    channelSpendable = channelUnits(balance.spendable);
    await loadPeople();
    keepSelection();
    paintContacts();
    paintChannels();
    paintPanel();
    paintCapacityHelp();
    loadHistory();
    loadArchive();
    // The note of an opening stays until the channel it announced is open.
    if (openNoted && Date.now() - openNoted > 10000 &&
        !channelList.some(ch => ["opening", "funded"].includes(String(ch.phase)))){
      openNoted = 0;
      channelNote("");
    }
  }catch(e){
    document.getElementById("channel-zone").hidden = true;
    document.getElementById("channel-state").innerHTML = channelRefusal("Channels unavailable", e);
  }finally{
    channelLoading = false;
  }
}

// Every five seconds while the tab is in view, and not at all otherwise: a
// wallet left on another tab, or in a hidden window, costs the node nothing.
setInterval(() => {
  if (!document.getElementById("view-channels").hidden && !document.hidden) loadChannels();
}, 5000);

// --- The panel: the channel with the person chosen on the left.

function selectedContact(){
  return selectedOwner ? contactOf(selectedOwner) : null;
}

// The channel the panel shows: one picked in the list of all channels, else
// the one in use with the contact chosen.
function panelChannel(){
  if (selectedChannel){
    const ch = channelById(selectedChannel);
    if (ch && !channelDone(ch)) return ch;
  }
  const c = selectedContact();
  return c ? contactLink(c) : null;
}

// The choice survives the refreshes; a contact removed, or a channel over,
// gives way to the first contact with an open channel, else the first one.
function keepSelection(){
  if (selectedChannel){
    const ch = channelById(selectedChannel);
    if (ch && !channelDone(ch)) return;
    selectedChannel = null;
  }
  if (selectedOwner && contactOf(selectedOwner)) return;
  const linked = contacts.find(c => {
    const ch = contactLink(c);
    return !!ch && String(ch.phase) === "open";
  });
  selectedOwner = linked ? String(linked.owner) : contacts.length ? String(contacts[0].owner) : null;
}

// Another person, or another channel: what was under way for the previous
// one is dropped, so that nothing prepared for one is sent to the other.
function selectPanel(owner, cid){
  // Another panel: the call followed on screen stops there, so that its
  // words never land under another contact's name (red-team campaign 8).
  callRound++;
  selectedOwner = owner || null;
  selectedChannel = cid || null;
  preparedChannel = null;
  removeAsked = null;
  channelAction("");
  channelNote("");
  showOpenForm();
  document.getElementById("channel-capacity-field").value = "";
  paintOpenPreview();
  panelKey = null;
  historyKey = null;
  document.getElementById("panel-history").innerHTML = "";
  paintContacts();
  paintPanel();
  loadHistory();
}

// Where the three steps stand with the person chosen: found, checked, paid.
function paintSteps(c){
  const reached = !c ? 0 : !c.verified ? 1 : 2;
  document.querySelectorAll("#channel-steps li").forEach((li, i) => {
    li.classList.toggle("done", i < reached);
    if (i === reached) li.setAttribute("aria-current", "step");
    else li.removeAttribute("aria-current");
  });
}

function panelHead(title, cls, who, mark){
  return `<div class="panel-head">
      <div><h2 class="${html(cls)}">${esc(title)}</h2><span class="who">${html(who)}</span></div>
      <span class="marks">${html(mark)}</span>
    </div>`;
}

function contactWho(c){
  // A name a reorganization gave to someone else is not shown as theirs.
  const sub = c.name ? `<span class="sub" translate="no">${esc("@" + c.name)}</span>`
    : (c.name_moved === true ? `<span class="sub">${esc("its name now belongs to someone else")}</span>` : "");
  return `<span translate="no">${esc(c.label)}</span>${html(sub)}`;
}

// Blocks out of a total, as six segments.
function segments(n, total, open){
  let lit = total > 0 ? Math.round(n * 6 / total) : 0;
  if (n > 0 && lit === 0) lit = 1;
  const cells = [0, 1, 2, 3, 4, 5].map(i => `<i class="${html(i < lit ? "on" : "")}"></i>`).join("");
  return `<div class="segments${html(open ? " open" : "")}" aria-hidden="true">${html(cells)}</div>
    <p class="help">${esc(n + " of " + total + " blocks")}</p>`;
}

// An addition of coins in progress (a splice): who adds how much, and where
// it stands — signed, then in a block, then buried.
function spliceBlock(ch, sp){
  const amount = channelUnits(sp.amount);
  const title = sp.ours === true ? "Adding Q21 to the channel" : "The other side is adding Q21 to the channel";
  // Its own depth, past the funding's (0.5.11): a 0.5.10 node gave none.
  const depth = Number(sp.depth) || Number(ch.funding_depth) || 1;
  const h = sp.height === null || sp.height === undefined ? null : Number(sp.height);
  let where;
  if (sp.dead === true){
    return `<div class="warn"><h3>This addition can no longer happen</h3>
      <p>A coin it was to add has been spent elsewhere, so it will never be in a block. Payments in this channel cannot resume: close it without the other side, below. Your share comes back to your balance after the channel's delay.</p>
    </div>`;
  }
  if (sp.signed !== true){
    where = `<p class="help">Waiting for the other side to sign it.</p>`;
  } else if (h === null || lastHeight === null){
    where = `<p class="help">Signed by both sides. Waiting for a block to include it.</p>`;
  } else {
    const n = Math.max(0, Math.min(depth, Number(lastHeight) - h + 1));
    where = segments(n, depth, false);
  }
  return `<div class="note"><h3>${esc(title)}</h3>
      <p>${esc("Amount added: " + (amount === null ? "—" : q21FromUnits(amount)) + " Q21")}</p>
      ${html(where)}
      <p class="help">Payments in this channel pause until it is buried in the chain, then resume by themselves. Nothing to do.</p>
    </div>`;
}

// A channel in use, whatever its phase.
function panelChannelBody(ch, c){
  const cid = String(ch.channel_id);
  const phase = String(ch.phase);
  const who = c ? contactWho(c) : channelPeerHtml(ch);
  const mark = (c ? contactMark(c) + " " : "") + channelState(ch);
  if (ch.behind){
    return panelHead("Private channel", "warning", who, mark) + `
      <div class="warn">
        <h3>This copy of the wallet is older than the channel</h3>
        <p>It was probably restored from an older backup. Nothing can be paid or closed from it: that would risk your funds.</p>
        <p>When the other side reconnects, or when its holder closes it, the channel closes with its latest balances, and your share comes back to your balance by itself. Leave this wallet open until then.</p>
      </div>`;
  }
  // While the note of the opening says it, the panel does not say it a
  // second time; the other side, which has no note, reads it here.
  if (phase === "opening" || phase === "funded"){
    const why = openNoted ? "" : `<p>${esc(channelDepthText())}</p>`;
    // The confirmations of the funding, one cell per block, as for a
    // closing: the channel opens once the last one is in.
    const [n, depth] = openProgress(ch);
    const where = ch.funding_height == null
      ? `<p class="help">Waiting for a block to include the funding.</p>` : "";
    return panelHead("Opening in progress", "", who, mark) + html(why) + `
      ${html(segments(n, depth, true))}
      ${html(where)}
      <p class="help">The channel opens once the last block is in: payments can start then.</p>`;
  }
  if (phase === "open"){
    const can = channelSendable(ch);
    const arriving = channelUnits(ch.pending_incoming);
    const comes = arriving !== null && arriving > 0n
      ? `<p class="help">${esc("Arriving, not yours yet: + " + shortQ21(arriving) + " Q21")}</p>` : "";
    // The other side showed an older copy of the channel: the holder closes
    // it, after confirming this wallet was not restored from a backup — never
    // the node by itself (red-team campaign 8).
    const older = ch.peer_behind === true && CHANNEL_ID.test(cid)
      ? `<div class="warn"><h3>The other side seems to run an older copy of this channel</h3>
          <p>It was probably restored from a backup, and can no longer pay or close safely. If you did not restore this wallet from a backup either, close the channel now: the other side gets its share back, and yours comes back after the delay.</p>
          <div class="buttons"><button type="button" class="secondary" data-channel-force="${esc(cid)}">Close without the peer…</button></div></div>` : "";
    const peer = peerOf(ch);
    // The other side unreachable: no Pay that can only fail, but the way to
    // reach it again.
    const o = c && OWNER_HEX.test(String(c.owner)) ? String(c.owner) : "";
    const wait = !peer
      ? `<div class="warn"><h3>The other side is not reachable right now</h3>
          <p>Its wallet must be open and connected: a computer asleep or closed drops the connection. Your funds stay in the channel, safe; you pay as soon as it is back.</p>
          ${html(o ? `<div class="buttons"><button type="button" class="secondary" data-contact-connect="${esc(o)}">Connect again</button></div>` : "")}</div>`
      : ch.synced === false
      ? `<p class="help">Reconnecting with the other side: payments resume in a few seconds.</p>` : "";
    // Coins being added: the chain decides when payments resume.
    const sp = ch.splice;
    const adding = sp ? spliceBlock(ch, sp) : "";
    const refused = !sp && ch.splice_refused === true
      ? `<p class="help">Your last addition crossed a payment from the other side and was not made. You can add again.</p>` : "";
    const add = peer && !sp && ch.splices === true && ch.synced !== false && !ch.in_flight
      ? `<button type="button" class="secondary" data-splice="${esc(cid)}">Add Q21</button>` : "";
    const pay = peer && !sp
      ? `<button type="button" class="action" data-pay="${esc(cid)}">Pay</button>` : "";
    return panelHead("Private channel", "ok", who, mark) + `
      <div class="tiles3">
        <div class="t mine"><div class="k">You can send</div><div class="v">${esc(shortQ21(can))}</div></div>
        <div class="t"><div class="k">They can send you</div><div class="v">${esc(shortQ21(channelReceivable(ch)))}</div></div>
        <div class="t"><div class="k">In the channel</div><div class="v">${esc(shortQ21(channelUsable(ch)))}</div></div>
      </div>
      ${html(adding)}${html(older)}${html(sp ? "" : comes)}${html(wait)}${html(refused)}
      ${html(add || pay ? `<div class="buttons">${html(add)}${html(pay)}</div>` : "")}`;
  }
  // Closing: the blocks still to wait, then the archives.
  const [n, depth] = closeProgress(ch);
  // A close alone waits out the safety delay — days, with nothing to do. One
  // quiet card that counts down, not an alarm (user request, 0.6.1).
  const left = releaseLeft(ch);
  if (left !== null && left > 0){
    return panelHead("Closing in progress", "", who, mark) + `
      <p>${esc("Your share comes back in " + left + " blocks, " + blocksDuration(left, channelInfo) + ". Nothing to do.")}</p>
      ${html(segments(n, depth, false))}`;
  }
  const text = phase === "forcing" && left !== 0
    ? "Closed without the other side: your share comes back after the safety delay. Nothing to do."
    : phase === "penalised"
    ? "The other side broadcast an old state of the channel: the whole channel comes back to you once this is confirmed."
    : "The channel is closing. Your share comes back to your balance by itself: nothing to do.";
  const again = phase === "closing" && !closeDone(ch) && CHANNEL_ID.test(cid)
    ? `<div class="buttons"><button type="button" class="secondary" data-close="${esc(cid)}">Close the channel</button></div>
       <p class="help">If the closing was interrupted by a lost connection, this finishes it.</p>` : "";
  return panelHead("Closing in progress", "warning", who, mark) + `
    <p>${esc(text)}</p>
    ${html(segments(n, depth, false))}
    <p class="help">Then it moves to the Archives, below.</p>
    ${html(again)}`;
}

// No channel with the contact chosen: the next safe step — connect, check
// with words, then open.
function panelContactBody(c){
  const o = String(c.owner);
  if (!c.connected){
    return panelHead("Private channel", "", contactWho(c), contactMark(c) + ` <span class="badge gray">not connected</span>`) + `
      <p>This contact cannot be reached right now: their wallet must be open.</p>
      <div class="buttons"><button type="button" class="action" data-contact-connect="${esc(o)}">Connect</button></div>`;
  }
  if (!c.verified){
    return panelHead("Check with words", "quantum", contactWho(c), contactMark(c)) + `
      <p>Is it really them? Call them, or meet them: both screens show the same words. Read them to each other, then say whether they match.</p>
      <p class="help">Never compare them by a message sent from this computer. Four words are enough between people who know each other's voice; take six for a large amount or someone you have never heard.</p>
      <div class="buttons">
        <button type="button" class="secondary" data-verify-start="${esc(o)}" data-words="4">4 words</button>
        <button type="button" class="action" data-verify-start="${esc(o)}" data-words="6">6 words</button>
      </div>`;
  }
  if (!contactPeer(c)){
    return panelHead("Private channel", "ok", contactWho(c), contactMark(c)) + `
      <p>The connection with this contact is not ready for a channel yet. Try again in a few seconds.</p>`;
  }
  return panelHead("Open a private channel", "ok", contactWho(c), contactMark(c)) + `
    <p>How much to set aside? It is the most you can send them; what you do not send comes back to you when the channel closes.</p>`;
}

// The panel is rebuilt only when what it shows changes: a refresh must not
// move a button from under a finger. The open form and the dialogs live
// beside it, and are never rebuilt by a refresh.
// The other channels still under way with the person of the panel's channel:
// one closing while a new one is open was nowhere to be seen (user report,
// 0.6.0 deployment).
function otherChannels(ch){
  const c = ch ? contactOfChannel(ch) : null;
  if (!c) return [];
  return channelList.filter(x => x !== ch && !channelDone(x) && channelOwner(x) === String(c.owner));
}

function otherChannelsNote(others){
  if (!others.length) return "";
  const rows = others.filter(x => CHANNEL_ID.test(String(x.channel_id))).map(x => {
    const l = releaseLeft(x);
    const back = l !== null && l > 0
      ? `<span class="help">${esc("Back in " + l + " blocks, " + blocksDuration(l, channelInfo))}</span>` : "";
    return `<div class="buttons other">${html(channelState(x))}${html(back)}<button type="button" class="secondary" data-show-channel="${esc(String(x.channel_id))}">Show</button></div>`;
  }).join("");
  return `<div class="note"><h3>Another channel with this person</h3>${html(rows)}</div>`;
}

function paintPanel(){
  const body = document.getElementById("panel-body");
  const foot = document.getElementById("panel-foot");
  const c = selectedChannel ? null : selectedContact();
  const ch = panelChannel();
  paintSteps(c || (ch ? contactOfChannel(ch) : null));
  const tip = lastHeight !== null ? String(lastHeight) : "";
  const others = otherChannels(ch);
  const key = JSON.stringify([LANG, c, ch, others.map(x => [String(x.channel_id), String(x.phase), releaseLeft(x)]),
                              ch ? channelPeers.some(p => String(p.id) === String(ch.peer)) : null,
                              c ? !!contactPeer(c) : null, removeAsked, ch && (String(ch.phase) !== "open" || ch.splice) ? tip : "",
                              openNoted !== 0]);
  const canOpen = !!(c && !ch && c.connected && c.verified && contactPeer(c));
  document.getElementById("channel-open-card").hidden = !canOpen || !!preparedOpen;
  if (!canOpen && preparedOpen) showOpenForm();
  if (key === panelKey) return;
  panelKey = key;
  document.getElementById("channel-panel").classList.toggle("live", !!(ch && String(ch.phase) === "open" && !ch.behind));
  if (ch){
    body.innerHTML = panelChannelBody(ch, c || contactOfChannel(ch)) + otherChannelsNote(others);
  } else if (c){
    body.innerHTML = panelContactBody(c);
  } else {
    body.innerHTML = `<h2>Private channel</h2>
      <p>Choose a contact, or find someone by their name: a channel opens with a person you have checked.</p>`;
  }
  // Closing a channel, at the bottom; removing a contact, when nothing is
  // left with them.
  const cid = ch ? String(ch.channel_id) : "";
  if (ch && String(ch.phase) === "open" && !ch.behind && ch.splice && CHANNEL_ID.test(cid)){
    // While coins are being added, a close agreed with the other side waits
    // for the chain; without it, the channel can still be closed alone.
    // An addition that can no longer happen: closing alone is the way out.
    foot.innerHTML = ch.splice.dead === true ? forceOffer(cid, true)
      : (peerOf(ch) ? "" : forceOffer(cid));
  } else if (ch && String(ch.phase) === "open" && !ch.behind && CHANNEL_ID.test(cid)){
    foot.innerHTML = `<div class="buttons"><button type="button" class="secondary" data-close="${esc(cid)}">Close the channel</button></div>
      <p class="help">${esc("What is yours, " + shortQ21(channelOwned(ch)) + " Q21, comes back to your balance once the closing is confirmed.")}</p>
      <p class="help">${esc(watchText(ch))}</p>`;
  } else if (c && !ch){
    const o = String(c.owner);
    foot.innerHTML = removeAsked === o
      ? `<div class="buttons"><button type="button" class="flat" data-contact-remove-confirm="${esc(o)}">Confirm the removal</button></div>`
      : `<div class="buttons"><button type="button" class="flat" data-contact-remove="${esc(o)}">Remove this contact</button></div>`;
  } else {
    foot.innerHTML = "";
  }
}

// How often to open the wallet while a channel is open: the delay is how
// long the other side's old state can wait on the chain before it can no
// longer be answered.
function watchText(ch){
  const d = Number(ch.delay);
  if (!Number.isSafeInteger(d) || d <= 0) return "Open this wallet regularly while the channel is open: it checks that the other side plays fair.";
  return "Open this wallet at least once every " + blocksDuration(d, channelInfo).replace(/^about /, "") +
    " while the channel is open: it checks that the other side plays fair.";
}

// --- The payments of the channel shown, as the node kept them.

async function loadHistory(){
  const ch = panelChannel();
  const zone = document.getElementById("panel-history");
  if (!ch || String(ch.phase) !== "open" || ch.behind || !CHANNEL_ID.test(String(ch.channel_id))){
    historyKey = null;
    zone.innerHTML = "";
    return;
  }
  const cid = String(ch.channel_id);
  const key = JSON.stringify([LANG, cid, ch.state, String(ch.local_balance), String(ch.pending_incoming)]);
  if (key === historyKey) return;
  let list;
  try{
    list = await call("channelhistory", '{"channel_id":' + JSON.stringify(cid) + '}');
  }catch(e){
    return;
  }
  // The panel may have moved to someone else while the node answered.
  const now = panelChannel();
  if (!now || String(now.channel_id) !== cid) return;
  historyKey = key;
  const rows = Array.isArray(list) ? list.slice().reverse().slice(0, 20) : [];
  zone.innerHTML = rows.length
    ? `<h3>In this channel</h3><ul class="history">${html(rows.map(r => {
        const dir = String(r.direction);
        const sent = dir === "sent";
        const amount = channelUnits(r.amount);
        const word = dir === "added" ? `<span>you added to the channel</span>`
          : dir === "added_by_peer" ? `<span>the other side added to the channel</span>`
          : sent ? `<span>you paid</span>` : `<span>you received</span>`;
        const plus = dir === "received" || dir === "added";
        return `<li><span><span class="when">${esc(historyDate(r.time))}</span> · ${html(word)}</span>
          <span class="v${html(plus ? " plus" : "")}">${esc((sent ? "− " : "+ ") + (amount === null ? "—" : shortQ21(amount)))}</span></li>`;
      }).join(""))}</ul>`
    : `<h3>In this channel</h3><p class="help">No payment yet.</p>`;
}

function historyDate(t){
  const n = Number(t);
  if (!Number.isSafeInteger(n) || n <= 0) return "—";
  return new Date(n * 1000).toLocaleString(q21Locale(), {day: "numeric", month: "short", hour: "2-digit", minute: "2-digit"});
}

// --- Archives: every channel that is over, kept for good by the node, by
// month and year.

let archiveList = [];
let archiveRead = 0;
let archiveShown = null;

async function loadArchive(){
  // The list changes when a channel ends: read again when one more is done,
  // and once a minute besides.
  const done = channelList.filter(channelDone).map(ch => String(ch.channel_id)).join(",");
  const fresh = Date.now() - archiveRead < 60000 && done === loadArchive.done;
  if (fresh) return paintArchive();
  try{
    const list = await call("channelarchive");
    archiveList = Array.isArray(list) ? list : [];
    archiveRead = Date.now();
    loadArchive.done = done;
  }catch(e){
    archiveList = [];
  }
  paintArchive();
}
loadArchive.done = null;

// The archives, and the channels whose funds are back but that the node
// still watches: both are over for the person in front of the page.
function archiveEntries(){
  const kept = archiveList.filter(a => CHANNEL_ID.test(String(a.channel_id)));
  const ids = new Set(kept.map(a => String(a.channel_id)));
  const back = channelList.filter(ch => channelDone(ch) && !ids.has(String(ch.channel_id))).map(ch => ({
    channel_id: ch.channel_id,
    peer_owner: channelOwner(ch),
    capacity: ch.capacity,
    we_funded: ch.we_funded === true,
    final_local: channelOwned(ch).toString(),
    closed_time: ch.close_time
  }));
  return kept.concat(back).sort((a, b) => (Number(b.closed_time) || 0) - (Number(a.closed_time) || 0));
}

function archiveWhen(a){
  const t = Number(a.closed_time);
  return Number.isSafeInteger(t) && t > 0 ? new Date(t * 1000) : null;
}

function paintArchive(){
  const entries = archiveEntries();
  document.getElementById("channel-archive-count").textContent = String(entries.length);
  const months = document.getElementById("archive-month");
  const years = document.getElementById("archive-year");
  const yearList = [...new Set(entries.map(archiveWhen).filter(d => d).map(d => d.getFullYear()))].sort((a, b) => b - a);
  const key = JSON.stringify([LANG, yearList]);
  if (key !== archiveShown){
    archiveShown = key;
    const m = months.value, y = years.value;
    const name = i => new Date(2000, i, 1).toLocaleString(q21Locale(), {month: "long"});
    months.innerHTML = `<option value="all">All months</option>` +
      [0,1,2,3,4,5,6,7,8,9,10,11].map(i => `<option value="${esc(String(i))}">${esc(name(i))}</option>`).join("");
    years.innerHTML = `<option value="all">All years</option>` +
      yearList.map(v => `<option value="${esc(String(v))}">${esc(String(v))}</option>`).join("");
    if ([...months.options].some(o => o.value === m)) months.value = m;
    if ([...years.options].some(o => o.value === y)) years.value = y;
  }
  const mv = months.value || "all", yv = years.value || "all";
  const shown = entries.filter(a => {
    const d = archiveWhen(a);
    if (mv === "all" && yv === "all") return true;
    if (!d) return false;
    return (mv === "all" || d.getMonth() === Number(mv)) && (yv === "all" || d.getFullYear() === Number(yv));
  });
  const rows = document.getElementById("channel-archive-rows");
  if (!shown.length){
    rows.innerHTML = entries.length
      ? `<tr><td colspan="5">No channel closed in this period.</td></tr>`
      : `<tr><td colspan="5">No closed channel yet.</td></tr>`;
    return;
  }
  rows.innerHTML = shown.map(a => {
    const d = archiveWhen(a);
    const when = d ? d.toLocaleDateString(q21Locale(), {day: "numeric", month: "short", year: "numeric"}) : "—";
    const c = OWNER_HEX.test(String(a.peer_owner || "")) ? contactOf(a.peer_owner) : null;
    const who = c
      ? `<span translate="no">${esc(c.label)}</span>`
      : `<span class="id">${trunc(String(a.channel_id), 8)}</span>`;
    // Without the close reserve the opener kept, as the amount was typed:
    // it is set on top at the opening, and it is what pays the close fee.
    const keep = a.we_funded === true ? closeReserve() : 0n;
    const cap = channelUnits(a.capacity), last = channelUnits(a.final_local);
    // Since 0.5.11 the node says what we put in (our additions too) and what
    // really reached the wallet, fees taken; before, the last balance stood
    // for it, and an addition by the other side read as a payment.
    const putIn = channelUnits(a.put_in);
    const cameBack = a.came_back === null || a.came_back === undefined ? null : channelUnits(a.came_back);
    const base = putIn !== null ? putIn : (a.we_funded === true ? cap : 0n);
    // Known from the chain, the figures are shown as they are, the close
    // reserve in both; guessed, the reserve is left out of both (round 5).
    const put = base === null ? null : cameBack !== null ? base : base > keep ? base - keep : 0n;
    const back = cameBack !== null ? cameBack : (last === null ? null : last > keep ? last - keep : 0n);
    // What moved does not depend on the reserve: our last balance less what
    // we put in, from the node's own figures.
    const moved = last === null || base === null ? null : last - base;
    const sign = moved === null ? "—" : moved < 0n ? "− " + shortQ21(-moved) : moved > 0n ? "+ " + shortQ21(moved) : shortQ21(0n);
    // Given up (its funding can never come back): nothing came back from
    // it, whatever its last balances said (campaign 10).
    // The side that funded it put nothing in for good: its funding left the
    // chain and its coins are back in its balance.
    if (a.how === "abandoned"){
      return `<tr>
        <td>${esc(when)}</td>
        <td class="peer">${html(who)}</td>
        <td class="num">${esc(a.we_funded === true ? "—" : shortQ21(0n))}</td>
        <td class="num">${esc("given up")}</td>
        <td class="num back">${esc(a.we_funded === true ? "—" : "nothing")}</td>
      </tr>`;
    }
    return `<tr>
        <td>${esc(when)}</td>
        <td class="peer">${html(who)}</td>
        <td class="num">${esc(put === null ? "—" : shortQ21(put))}</td>
        <td class="num">${esc(sign)}</td>
        <td class="num back">${esc(back === null ? "—" : shortQ21(back))}</td>
      </tr>`;
  }).join("");
}

document.getElementById("archive-toggle").addEventListener("click", ev => {
  const b = ev.currentTarget;
  const open = b.getAttribute("aria-expanded") !== "true";
  b.setAttribute("aria-expanded", open ? "true" : "false");
  document.getElementById("archive-body").hidden = !open;
  if (open) paintArchive();
});
document.getElementById("archive-month").addEventListener("change", paintArchive);
document.getElementById("archive-year").addEventListener("change", paintArchive);

// --- Opening: review, then confirm.

function showOpenForm(){
  preparedOpen = null;
  document.getElementById("channel-open-confirmation").hidden = true;
  const c = selectedChannel ? null : selectedContact();
  document.getElementById("channel-open-card").hidden =
    !(c && !panelChannel() && c.connected && c.verified && contactPeer(c));
}

document.getElementById("channel-capacity-field").addEventListener("input", paintOpenPreview);

document.getElementById("channel-open-form").addEventListener("submit", async ev => {
  ev.preventDefault();
  channelNote("");
  openNoted = 0;
  const refuse = m => {
    channelNote(`<div class="warn"><h3>Channel not prepared</h3><p>${esc(m)}</p></div>`);
  };
  // The peer is the one whose session proved to be the contact chosen:
  // never a peer picked by its place in a list.
  const c = selectedContact();
  const p = c ? contactPeer(c) : null;
  if (!c || !p) return refuse("The connection with this contact is not ready for a channel yet. Try again in a few seconds.");
  const peer = channelPeerKey(p);
  const amount = unitsFromQ21(document.getElementById("channel-capacity-field").value);
  if (amount === null) return refuse("Invalid capacity. Expected a number in Q21, with at most eight decimal places.");
  if (amount <= 0n) return refuse("The capacity must be greater than zero.");

  // Read again now, as for a send: a block may have arrived, or a payment
  // left, since the page last looked.
  let spendable = null;
  try{
    const [balance, info] = await Promise.all([call("getbalance"), call("getinfo")]);
    spendable = unitsOf(balance.spendable);
    channelInfo = info;
    channelTerms = info.channel_terms || null;
  }catch(e){
    return refuse("Could not read the balance again; nothing was opened: " + e.message);
  }
  // The choice may have changed while the node answered.
  const still = selectedContact();
  if (!still || String(still.owner) !== String(c.owner)) return;
  const terms = channelTerms;
  // The amount typed is what can be sent: the close reserve comes on top.
  const reserve = closeReserve();
  const capacity = amount + reserve;
  if (terms && capacity < unitsOf(terms.min_capacity))
    return refuse("The capacity must be at least " + terms.min_capacity.q21 + " Q21.");
  if (terms && capacity > unitsOf(terms.max_capacity))
    return refuse("The capacity can be at most " + terms.max_capacity.q21 + " Q21.");
  const fee = terms ? unitsOf(terms.open_fee) : 0n;
  const total = capacity + fee;
  if (total > spendable){
    return refuse("Not enough funds: " + q21FromUnits(total) + " Q21 needed with the fee, " +
                  q21FromUnits(spendable) + " Q21 spendable.");
  }
  const sure = !!c.verified;
  document.getElementById("channel-open-unverified").hidden = sure;
  document.getElementById("channel-open-assume").checked = false;
  document.getElementById("channel-open-button").disabled = !sure;
  const feeRow = terms
    ? `<div class="l"><span class="k">Funding fee, on the chain</span><span class="v">${esc(q21FromUnits(fee))} Q21</span></div>`
    : "";
  document.getElementById("channel-open-recap").innerHTML =
      `<div class="l"><span class="k">With</span><span class="v" translate="no">${esc(c.label)}</span></div>`
    + `<div class="l"><span class="k">You can send in it</span><span class="v">${esc(q21FromUnits(amount))} Q21</span></div>`
    + html(reserve > 0n ? `<div class="l"><span class="k">Kept to close it alone, comes back to you</span><span class="v">${esc(q21FromUnits(reserve))} Q21</span></div>` : "")
    + `<div class="l"><span class="k">Locked in the channel</span><span class="v">${esc(q21FromUnits(capacity))} Q21</span></div>`
    + html(feeRow)
    + `<div class="l total"><span class="k">Total debited</span><span class="v">${esc(q21FromUnits(total))} Q21</span></div>`
    + `<div class="l"><span class="k">Balance after</span><span class="v">${esc(q21FromUnits(spendable - total))} Q21</span></div>`;
  document.getElementById("channel-open-delay").textContent = channelDelayText(null);
  preparedOpen = {peer: peer, owner: String(c.owner), capacity: capacity, sure: sure};
  document.getElementById("channel-open-card").hidden = true;
  document.getElementById("channel-open-confirmation").hidden = false;
});

document.getElementById("channel-open-cancel").addEventListener("click", showOpenForm);

document.getElementById("channel-open-assume").addEventListener("change", ev => {
  document.getElementById("channel-open-button").disabled = !ev.target.checked;
});

document.getElementById("channel-open-button").addEventListener("click", async () => {
  if (!preparedOpen || channelBusy) return;
  if (!preparedOpen.sure && !document.getElementById("channel-open-assume").checked) return;
  if (preparedOpen.owner !== selectedOwner){ showOpenForm(); return; }
  channelBusy = true;
  const b = document.getElementById("channel-open-button");
  b.disabled = true;
  b.textContent = "Opening…";
  const p = preparedOpen;
  try{
    // The capacity leaves as digits, like the amount of a send.
    await call("channelopen", '{"peer":' + JSON.stringify(p.peer) +
                              ',"capacity":' + p.capacity.toString() + maxFeeField() + '}');
    document.getElementById("channel-capacity-field").value = "";
    paintOpenPreview();
    channelNote(`<div class="note"><h3>✓ Opening requested</h3><p>${esc(channelDepthText())}</p></div>`);
    openNoted = Date.now();
  }catch(e){
    channelNote(channelRefusal("Channel not opened", e, `<p>No funds have moved.</p>`));
  }finally{
    showOpenForm();
    b.disabled = false;
    b.textContent = "Open the channel";
    channelBusy = false;
    loadChannels();
  }
});

// --- Paying and closing.

function forceOffer(cid, alone){
  if (!alone) return closeChoices(cid, false);
  return `<div class="note"><h3>Close this channel alone</h3>
    <p>The channel closes from this wallet, without the other side. Your share comes back after the delay agreed at the opening.</p>
    <div class="buttons"><button type="button" class="secondary" data-channel-force="${esc(cid)}">Close without the peer…</button></div></div>`;
}

// The other side offline: the two ways to close, side by side, each with its
// wait in blocks and in time — a few blocks together, the safety delay alone.
// The holder chose without seeing that closing alone meant days, not minutes
// (user report, 0.6.0 deployment). `wait`: a button that leaves the dialog.
function closeChoices(cid, wait){
  const ch = channelById(cid);
  const d = ch && ch.delay != null ? Number(ch.delay) : channelTerms ? Number(channelTerms.delay_blocks) : NaN;
  const alone = Number.isSafeInteger(d) && d > 0
    ? "Your share comes back only after the channel's safety delay: " + d + " blocks, " + blocksDuration(d, channelInfo) + "."
    : "Your share comes back only after the channel's safety delay.";
  // The money-back time of a cooperative close is one confirmation, the same
  // the confirm dialog quotes — not the funding depth, which is only when the
  // channel is fully buried. Quoting the depth overstated the wait and nudged
  // toward closing alone (campaign 13, human).
  const together = "Once both sides are online, close it together: your share comes back after one confirmation, " +
    blocksDuration(1, channelInfo) + ".";
  const stay = wait
    ? `<div class="buttons"><button type="button" class="secondary" data-channel-back>I will wait</button></div>` : "";
  return `<div class="note"><h3>The other side is not connected</h3>
    <p>There are two ways to close this channel.</p></div>
    <div class="note"><h3>1. Wait for it to reconnect</h3>
    <p>${esc(together)}</p>${html(stay)}</div>
    <div class="note"><h3>2. Close alone now</h3>
    <p>${esc(alone)}</p>
    <div class="buttons"><button type="button" class="secondary" data-channel-force="${esc(cid)}">Close without the peer…</button></div></div>`;
}

function paintPayForm(cid){
  const ch = channelById(cid);
  preparedChannel = null;
  if (!ch || !CHANNEL_ID.test(cid)){ channelAction(""); return; }
  channelAction(`
    <form id="channel-pay-form" autocomplete="off" data-channel="${esc(cid)}">
      <h3>Pay ${html(channelPeerHtml(ch))}</h3>
      <label for="channel-pay-field">Amount (Q21)</label>
      <input type="text" id="channel-pay-field" placeholder="0.00000000" inputmode="decimal" spellcheck="false" autocomplete="off">
      <div class="help">${esc("You can send up to " + q21FromUnits(channelSendable(ch)) + " Q21 in this channel, at once and with no fee.")}</div>
      <div class="buttons">
        <button type="button" class="secondary" data-channel-back>Back</button>
        <button type="submit" class="action">Review</button>
      </div>
    </form>
    <div id="channel-pay-result"></div>`);
  document.getElementById("channel-action").scrollIntoView({block: "nearest"});
  document.getElementById("channel-pay-field").focus();
}

// Adding coins to an open channel: from the available balance, through the
// chain, to the same channel with the same person.
function paintSpliceForm(cid){
  const ch = channelById(cid);
  preparedChannel = null;
  if (!ch || !CHANNEL_ID.test(cid) || ch.behind){ channelAction(""); return; }
  const fee = channelTerms ? unitsOf(channelTerms.open_fee) : null;
  const most = channelSpendable !== null && fee !== null && channelSpendable > fee ? channelSpendable - fee : null;
  channelAction(`
    <form id="channel-splice-form" autocomplete="off" data-channel="${esc(cid)}">
      <h3>Add Q21 to this channel</h3>
      <label for="channel-splice-field">Amount to add (Q21)</label>
      <input type="text" id="channel-splice-field" placeholder="0.00000000" inputmode="decimal" spellcheck="false" autocomplete="off">
      <div class="help">It comes from your available balance. Once the addition is buried in the chain, a few blocks, you can send that much more in this channel; payments pause until then.</div>
      ${html(most !== null ? `<div class="help">${esc("You can add up to " + q21FromUnits(most) + " Q21.")}</div>` : "")}
      <div class="buttons">
        <button type="button" class="secondary" data-channel-back>Back</button>
        <button type="submit" class="action">Review</button>
      </div>
    </form>
    <div id="channel-splice-result"></div>`);
  document.getElementById("channel-action").scrollIntoView({block: "nearest"});
  document.getElementById("channel-splice-field").focus();
}

async function reviewSplice(form){
  const cid = form.dataset.channel;
  const out = document.getElementById("channel-splice-result");
  const refuse = m => {
    out.innerHTML = `<div class="warn"><h3>Addition not prepared</h3><p>${esc(m)}</p></div>`;
  };
  if (!CHANNEL_ID.test(cid)) return;
  const amount = unitsFromQ21(document.getElementById("channel-splice-field").value);
  if (amount === null) return refuse("Invalid amount. Expected a number in Q21, with at most eight decimal places.");
  if (amount <= 0n) return refuse("The amount must be greater than zero.");
  let ch;
  try{
    ch = await call("channelinfo", '{"channel_id":' + JSON.stringify(cid) + '}');
  }catch(e){
    out.innerHTML = channelRefusal("Addition not prepared", e);
    return;
  }
  const form2 = document.getElementById("channel-splice-form");
  if (!form2 || form2.dataset.channel !== cid) return;
  if (ch.behind) return refuse("This copy of the wallet is older than the channel: nothing can be added from it.");
  if (String(ch.phase) !== "open") return refuse("This channel is not open: it can no longer carry payments.");
  if (ch.splice) return refuse("Coins are being added to this channel already. Wait until the addition is buried.");
  if (ch.in_flight) return refuse("A payment is still settling in this channel. Try again in a few seconds.");
  const fee = channelTerms ? unitsOf(channelTerms.open_fee) : 0n;
  if (channelSpendable !== null && amount + fee > channelSpendable){
    return refuse("Your available balance is too low for this amount and the fee.");
  }
  const total = channelUsable(ch) + amount;
  preparedChannel = {kind: "splice", cid: cid, amount: amount};
  channelAction(`
    <h3>Confirm the addition</h3>
    <div class="warn">
      <h3>An addition goes through the chain</h3>
      <p>Its coins leave your available balance now. Payments in this channel pause until it is buried in the chain, a few blocks; the channel stays the same, with the same person.</p>
    </div>
    <div class="recap">
      <div class="l"><span class="k">With</span><span class="v">${html(channelPeerHtml(ch))}</span></div>
      <div class="l"><span class="k">Amount added</span><span class="v">${esc(q21FromUnits(amount))} Q21</span></div>
      <div class="l"><span class="k">Fee, on the chain</span><span class="v">${esc(q21FromUnits(fee))} Q21</span></div>
      <div class="l"><span class="k">In the channel afterwards</span><span class="v">${esc(q21FromUnits(total))} Q21</span></div>
      <div class="l"><span class="k">You can send afterwards</span><span class="v">${esc(q21FromUnits(channelSendable(ch) + amount))} Q21</span></div>
    </div>
    <div class="buttons">
      <button type="button" class="secondary" data-channel-back>Back</button>
      <button type="button" class="action" data-channel-confirm>Add now</button>
    </div>`);
}

async function reviewPayment(form){
  const cid = form.dataset.channel;
  const out = document.getElementById("channel-pay-result");
  const refuse = m => {
    out.innerHTML = `<div class="warn"><h3>Payment not prepared</h3><p>${esc(m)}</p></div>`;
  };
  if (!CHANNEL_ID.test(cid)) return;
  const amount = unitsFromQ21(document.getElementById("channel-pay-field").value);
  if (amount === null) return refuse("Invalid amount. Expected a number in Q21, with at most eight decimal places.");
  if (amount <= 0n) return refuse("The amount must be greater than zero.");
  // The channel is read again: a payment may have arrived or left since the
  // panel was drawn.
  let ch;
  try{
    ch = await call("channelinfo", '{"channel_id":' + JSON.stringify(cid) + '}');
  }catch(e){
    out.innerHTML = channelRefusal("Payment not prepared", e);
    return;
  }
  // The panel may have moved to someone else while the node answered: the
  // confirmation is drawn only under the form it answers.
  const form2 = document.getElementById("channel-pay-form");
  if (!form2 || form2.dataset.channel !== cid) return;
  if (ch.behind) return refuse("This copy of the wallet is older than the channel: nothing can be paid from it.");
  if (String(ch.phase) !== "open") return refuse("This channel is not open: it can no longer carry payments.");
  if (ch.in_flight) return refuse("A payment is already in flight in this channel. Wait a few seconds for it to settle, then pay again.");
  const can = channelSendable(ch);
  if (amount > can){
    return refuse("Not enough in this channel: " + q21FromUnits(amount) + " Q21 requested, " +
                  q21FromUnits(can) + " Q21 available.");
  }
  preparedChannel = {kind: "pay", cid: cid, amount: amount};
  const sure = channelPeerVerified(ch);
  channelAction(`
    <h3>Confirm the payment</h3>
    <div class="warn">
      <h3>A channel payment is final</h3>
      <p>It reaches the peer at once, with no fee, and cannot be taken back once settled. Re-read the amount: it is the only check you have left.</p>
    </div>
    <div class="recap">
      <div class="l"><span class="k">To</span><span class="v">${html(channelPeerHtml(ch))}</span></div>
      <div class="l"><span class="k">Amount</span><span class="v">${esc(q21FromUnits(amount))} Q21</span></div>
      <div class="l"><span class="k">Fee</span><span class="v">${esc(q21FromUnits(0n))} Q21</span></div>
      <div class="l"><span class="k">Left in the channel</span><span class="v">${esc(q21FromUnits(can - amount))} Q21</span></div>
    </div>
    ${html(sure ? "" : assumeBlock())}
    <div class="buttons">
      <button type="button" class="secondary" data-channel-back>Back</button>
      <button type="button" class="action" data-channel-confirm${html(sure ? "" : " disabled")}>Pay now</button>
    </div>`);
}

// What a close returns, and what it costs. A close without the other side
// pays the high fee, so that it gets through even a crowded network; the
// side that opened the channel pays it.
function closeRecap(ch, force){
  let feeRow = "";
  if (force){
    const fee = channelUnits(ch.force_close_fee);
    feeRow = ch.we_funded === true && fee !== null
      ? `<div class="l"><span class="k">Closing fee, high so that it gets through</span><span class="v">${esc(q21FromUnits(fee))} Q21</span></div>`
      : `<div class="l"><span class="k">Closing fee</span><span class="v">paid by the side that opened the channel</span></div>`;
    // Then each side's own transaction that brings its share to its
    // wallet, after the delay: its fee too (campaign 10, `regul`).
    if (channelTerms){
      feeRow += `<div class="l"><span class="k">Fee to bring your share to your wallet</span><span class="v">${esc(channelTerms.close_fee.q21)} Q21</span></div>`;
    }
  } else if (channelTerms){
    feeRow = `<div class="l"><span class="k">Closing fee</span><span class="v">${esc(channelTerms.close_fee.q21)} Q21</span></div>`;
  }
  return `<div class="recap">
      <div class="l"><span class="k">With</span><span class="v">${html(channelPeerHtml(ch))}</span></div>
      <div class="l"><span class="k">Your balance in the channel</span><span class="v">${esc(q21FromUnits(channelOwned(ch)))} Q21</span></div>
      ${html(feeRow)}
    </div>`;
}

function paintCloseDialog(cid){
  const ch = channelById(cid);
  preparedChannel = null;
  if (!ch || !CHANNEL_ID.test(cid)){ channelAction(""); return; }
  if (ch.behind){ channelAction(""); return; }
  // Offline, a closing agreed with the other side cannot start: the two
  // choices instead of a button that could only be refused.
  if (!peerOf(ch)){
    channelAction(`<h3>Close the channel</h3>${html(closeChoices(cid, true))}`);
    document.getElementById("channel-action").scrollIntoView({block: "nearest"});
    return;
  }
  preparedChannel = {kind: "close", cid: cid};
  const fee = channelTerms
    ? `<p>${esc("The closing fee, " + channelTerms.close_fee.q21 + " Q21, is taken from your balance in the channel.")}</p>` : "";
  channelAction(`
    <h3>Close the channel</h3>
    <div class="warn">
      <h3>Closing ends the channel</h3>
      <p>Both balances go back to the chain in one transaction agreed with the peer. Your share joins your available balance once a block confirms it, about two minutes later: a closing agreed with the peer has no delay.</p>
      ${html(fee)}
      <p>${esc(channelDelayText(ch))}</p>
    </div>
    ${html(closeRecap(ch, false))}
    <div class="buttons">
      <button type="button" class="secondary" data-channel-back>Back</button>
      <button type="button" class="action" data-channel-confirm>Close now</button>
    </div>`);
  document.getElementById("channel-action").scrollIntoView({block: "nearest"});
}

function paintForceDialog(cid){
  const ch = channelById(cid);
  preparedChannel = null;
  if (!ch || !CHANNEL_ID.test(cid)){ channelAction(""); return; }
  if (ch.behind){ channelAction(""); return; }
  const peerOlder = ch.peer_behind === true;
  preparedChannel = {kind: "force", cid: cid, despiteClaim: ch.behind_claimed === true || peerOlder};
  // The other side said this copy is older and never proved it: harmless
  // if it lied, a total loss if this wallet was restored from a backup. The
  // holder knows which, and confirms (red-team campaign 6, C1).
  const claim = ch.behind_claimed === true
    ? `<div class="warn"><h3>The other side says this copy is old</h3>
        <p>It never proved it. If you restored this wallet from a backup, do not close alone: an old copy closed alone can lose the whole channel. If you did not, you can go on.</p>
        <label class="assume"><input type="checkbox" id="force-claim-ack"> I did not restore this wallet from a backup</label></div>`
    : peerOlder
    ? `<div class="warn"><h3>The other side seems to run an older copy</h3>
        <p>Close alone only if this wallet was not restored from a backup: if it was, its latest state is an old one, and closing alone could lose the whole channel.</p>
        <label class="assume"><input type="checkbox" id="force-claim-ack"> I did not restore this wallet from a backup</label></div>`
    : "";
  channelAction(`
    <h3>Close without the peer</h3>
    ${html(claim)}
    <div class="warn">
      <h3>Use this only if the peer is gone</h3>
      <p>Your node puts the latest state of the channel on the chain by itself. The peer's share goes back to it; yours comes back once the delay has passed.</p>
      <p>${esc(channelDelayText(ch))}</p>
      <p>A closing agreed with the peer is faster and costs less: if it may come back, wait for it.</p>
      <p>If this wallet's folder has ever been replaced by a copy since the channel opened, do not close alone: an old copy closed alone can lose the whole channel. If someone told you to close alone or to put back a copy, wait: nobody helping you needs either, and waiting is the safe choice.</p>
    </div>
    ${html(closeRecap(ch, true))}
    <div class="buttons">
      <button type="button" class="secondary" data-channel-back>Back</button>
      <button type="button" class="action" data-channel-confirm>Close without the peer</button>
    </div>`);
}

// The payment or the close confirmed on screen, sent. Its figures are the
// ones prepared at review; the node checks them again on its side.
async function confirmChannel(button){
  const p = preparedChannel;
  if (!p || channelBusy) return;
  if (p.kind === "force" && p.despiteClaim){
    const ack = document.getElementById("force-claim-ack");
    if (!ack || !ack.checked){
      channelNote(`<div class="warn"><p>Tick the box first, only if this wallet was not restored from a backup.</p></div>`);
      return;
    }
  }
  channelBusy = true;
  button.disabled = true;
  try{
    if (p.kind === "splice"){
      button.textContent = "Adding…";
      const r = await call("channelsplice", '{"channel_id":' + JSON.stringify(p.cid) +
                                            ',"amount":' + p.amount.toString() + maxFeeField() + '}');
      preparedChannel = null;
      channelAction("");
      channelNote(r.signed === true
        ? `<div class="note"><h3>✓ Addition under way</h3><p>Both sides signed it; it now waits for the chain. This panel follows it until payments resume.</p></div>`
        : `<div class="note"><h3>✓ Addition sent</h3><p>The other side has not signed it yet: it completes on its own when it does.</p></div>`, "ok");
    } else if (p.kind === "pay"){
      button.textContent = "Paying…";
      let r;
      try{
        r = await call("channelpay", '{"channel_id":' + JSON.stringify(p.cid) +
                                     ',"amount":' + p.amount.toString() + '}');
      }catch(e){
        // The peer dropped after the payment was signed: it is not lost, it
        // completes when the link comes back.
        if (!/completes when the channel reconnects/i.test(e.message)) throw e;
        r = {status: "pending", offline: true};
      }
      preparedChannel = null;
      channelAction("");
      if (String(r.status) === "settled"){
        channelNote(`<div class="note"><h3>✓ Payment settled</h3><p>It reached the peer at once, and can no longer be undone.</p></div>`, "ok");
      } else {
        channelNote(`<div class="note"><h3><span class="badge pending">${render(spinner())} pending</span> Payment pending</h3>
           <p>${esc(r.offline
             ? "The peer went offline during the payment. It completes on its own when the peer reconnects."
             : "The peer has not confirmed it yet. It completes on its own, even after a reconnection: the balances above show it once it does.")}</p></div>`);
      }
    } else {
      button.textContent = "Closing…";
      let note = p.kind === "force"
        ? "Your node has put the latest state on the chain. This panel shows the closing until your share is back in your wallet."
        : "The peer has the closing to sign. The closing transaction then waits for a block, and this panel follows it until the funds are back.";
      try{
        await call("channelclose", '{"channel_id":' + JSON.stringify(p.cid) +
                                   (p.kind === "force" ? ',"force":true' : '') +
                                   (p.kind === "force" && p.despiteClaim ? ',"despite_claim":true' : '') + '}');
      }catch(e){
        if (p.kind === "force" || !/completes when the channel reconnects/i.test(e.message)) throw e;
        note = "The peer went offline during the closing. It completes on its own when the peer reconnects.";
      }
      preparedChannel = null;
      channelAction("");
      channelNote(`<div class="note"><h3>✓ Closing requested</h3><p>${esc(note)}</p></div>`, "ok");
    }
  }catch(e){
    preparedChannel = null;
    const offline = (p.kind === "close" && /not connected|cannot receive a cooperative close/i.test(e.message))
      || /without proving it/i.test(e.message);
    channelAction("");
    channelNote(channelRefusal(p.kind === "pay" ? "Payment not made"
                               : p.kind === "splice" ? "Nothing added" : "Channel not closed", e,
                               `<p>No funds have moved.</p>`) +
                (offline ? forceOffer(p.cid, /cannot receive a cooperative close/i.test(e.message)) : ""));
  }finally{
    channelBusy = false;
    loadChannels();
  }
}

// A row of the list of all channels brings its channel into the panel.
document.getElementById("channel-rows").addEventListener("click", ev => {
  const pay = ev.target.closest("button[data-pay]");
  const close = ev.target.closest("button[data-close]");
  const show = ev.target.closest("button[data-show-channel]");
  const b = pay || close || show;
  if (!b) return;
  const cid = pay ? pay.dataset.pay : close ? close.dataset.close : show.dataset.showChannel;
  if (!CHANNEL_ID.test(cid)) return;
  const ch = channelById(cid);
  const c = ch ? contactOfChannel(ch) : null;
  // The contact's panel shows one channel: any other comes by its id.
  const main = !!c && contactLink(c) === ch;
  selectPanel(main ? String(c.owner) : null, main ? null : cid);
  document.getElementById("channel-panel").scrollIntoView({block: "start"});
  if (pay) paintPayForm(cid); else if (close) paintCloseDialog(cid);
});

// One listener for the whole panel: its content is rebuilt at every step.
document.getElementById("channel-panel").addEventListener("click", async ev => {
  const b = ev.target.closest("button");
  if (!b) return;
  if (b.matches("[data-channel-back]")){
    preparedChannel = null;
    channelAction("");
    return;
  }
  if (b.dataset.pay){ paintPayForm(b.dataset.pay); return; }
  if (b.dataset.splice){ paintSpliceForm(b.dataset.splice); return; }
  if (b.dataset.close){ paintCloseDialog(b.dataset.close); return; }
  if (b.dataset.channelForce){ paintForceDialog(b.dataset.channelForce); return; }
  if (b.dataset.showChannel){
    if (CHANNEL_ID.test(b.dataset.showChannel)) selectPanel(null, b.dataset.showChannel);
    return;
  }
  if (b.matches("[data-channel-confirm]")){ confirmChannel(b); return; }
  if (b.dataset.verifyStart){ startVerification(b); return; }
  const o = b.dataset.contactConnect || b.dataset.contactRemove || b.dataset.contactRemoveConfirm || "";
  if (!OWNER_HEX.test(o)) return;
  if (b.dataset.contactRemove){
    removeAsked = o;
    paintPanel();
    return;
  }
  if (b.dataset.contactRemoveConfirm){
    removeAsked = null;
    try{
      await call("contactremove", '{"owner":' + JSON.stringify(o) + '}');
      channelNote("");
    }catch(e){
      channelNote(peopleRefusal("Contact not removed", e));
    }
    loadChannels();
    return;
  }
  // Connect: the node calls the contact where it announced it listens, or
  // asks its peers where that is first. The page then follows the call by
  // itself, and says how it ended: until 0.5.7 a call that failed left
  // "Calling this contact…" on the screen for ever. Since 0.5.9 a call that
  // does not go through is tried again by the page itself, every half
  // minute for five minutes, with the time to the next try in view: a
  // computer that just woke or a Tor still publishing its address answers a
  // minute later, and the person no longer presses Connect again and again.
  b.disabled = true;
  const round = ++callRound;
  const started = Date.now();
  try{
    for (;;){
      const st = await callOnce(o, round);
      if (st === null) return;
      if (st === "connected" || (st !== "unreachable" && st !== "not_found")) break;
      if (Date.now() - started >= CALL_RETRY_FOR_MS){ paintCall(st, -1); break; }
      for (let s = CALL_NEXT_TRY_S; s > 0; s--){
        paintCall(st, s);
        await new Promise(ok => setTimeout(ok, 1000));
        if (round !== callRound) return;
      }
    }
  }catch(e){
    if (round === callRound) channelNote(peopleRefusal("Contact not connected", e));
  }finally{
    b.disabled = false;
  }
  loadChannels();
});

// The calls of contacts: the newest one alone is followed on the page.
let callRound = 0;
// How long the page keeps trying a contact that does not answer, and the
// pause between two tries.
const CALL_RETRY_FOR_MS = 300000;
const CALL_NEXT_TRY_S = 30;

// One call, followed until it ends: its last status, or null when a newer
// call took over.
async function callOnce(o, round){
  const r = await call("contactconnect", '{"owner":' + JSON.stringify(o) + '}');
  let st = String(r.status);
  paintCall(st);
  for (let i = 0; i < 30 && (st === "dialing" || st === "searching"); i++){
    await new Promise(ok => setTimeout(ok, 3000));
    if (round !== callRound) return null;
    const c = await call("contactconnect", '{"owner":' + JSON.stringify(o) + ',"check":true}');
    st = String(c.status);
    paintCall(st);
  }
  return st;
}

// What the page says of a call. `next`: seconds before the page tries
// again by itself; negative once it stopped trying. The words reassure: a
// contact that does not answer yet is most often a computer waking up or a
// Tor still publishing its address, not a failure.
function paintCall(status, next){
  if (status === "connected"){
    channelNote(`<div class="note"><h3>✓ Connected</h3><p>You can now open a channel with this contact, or verify it.</p></div>`, "ok");
  }else if (status === "dialing"){
    channelNote(`<div class="note"><h3>Calling this contact…</h3><p>Through Tor, this takes up to a minute.</p></div>`, "ok");
  }else if (status === "searching"){
    channelNote(`<div class="note"><h3>Looking for this contact…</h3><p>The computers you are connected to are asked where it is.</p></div>`, "ok");
  }else if (status === "unreachable" || status === "not_found"){
    if (next > 0){
      // The countdown alone changes: the note is not rebuilt, nor scrolled
      // to, every second.
      const shown = document.querySelector("#channel-note [data-call-wait]");
      const line = document.getElementById("call-next");
      if (shown && shown.dataset.callWait === status && line){
        line.textContent = "Next try in " + next + " s.";
        return;
      }
      channelNote(status === "unreachable"
        ? `<div class="note" data-call-wait="unreachable"><h3>Trying to reach this contact…</h3><p>Their computer may have just woken up or been updated: this can take a few minutes. The wallet tries again by itself.</p><p class="help" id="call-next">${esc("Next try in " + next + " s.")}</p></div>`
        : `<div class="note" data-call-wait="not_found"><h3>This contact cannot receive calls yet</h3><p>But they can call you: ask them to press Connect on their side. Meanwhile, the wallet keeps looking for them.</p><p class="help" id="call-next">${esc("Next try in " + next + " s.")}</p></div>`);
    }else if (status === "unreachable"){
      channelNote(`<div class="warn"><h3>This contact cannot be reached for now</h3><p>Their wallet is probably closed, or their computer asleep. Nothing is lost: press Connect again later, or ask them to call you.</p></div>`);
    }else{
      channelNote(`<div class="warn"><h3>This contact cannot receive calls yet</h3><p>But they can call you: ask them to press Connect on their side.</p></div>`);
    }
  }
}

// Whether this wallet can be called, in words: from the check of its own
// onion address (`getinfo`, `onion.check`). Empty when there is nothing to
// say (a node reachable in the clear: the Network page tells its router's
// answer).
function reachWords(info){
  if (!info) return "";
  if (!info.reachable_session){
    return "Your contacts cannot call this wallet for now: on the Network page, turn on “Become a node” (with Tor, your address stays hidden). You can still call them.";
  }
  if (!info.tor_session) return "";
  const o = info.onion || {};
  if (!o.service) return "Tor is preparing your address: your contacts can call you in a few minutes.";
  if (o.check === "reachable") return "Your contacts can call you: your address answers.";
  if (o.check === "unreachable") return "Your address does not answer right now. The wallet starts Tor again by itself: nothing to do for now.";
  return "Your address is being set up on the network, a few minutes after the wallet opens or the computer wakes: your contacts can call you in a moment.";
}

document.getElementById("channel-action").addEventListener("submit", ev => {
  const splice = ev.target.closest("#channel-splice-form");
  if (splice){
    ev.preventDefault();
    reviewSplice(splice);
    return;
  }
  const form = ev.target.closest("#channel-pay-form");
  if (!form) return;
  ev.preventDefault();
  reviewPayment(form);
});

document.getElementById("channel-action").addEventListener("change", ev => {
  if (!ev.target.matches("input[data-assume]")) return;
  const b = document.querySelector("#channel-action button[data-channel-confirm]");
  if (b) b.disabled = !ev.target.checked;
});

// --- Contacts, identity and names.
//
// A contact is a local name pinned to the identity address a peer's channel
// session proves (see `contacts.rs`): the page names the people behind the
// peers — in the list, the panel and the confirmations — and anything that
// moves funds toward a peer that is not a verified contact asks for a tick
// first. A contact is verified by words read aloud: the two wallets draw
// them together, and both screens show the same ones only if no one stands
// between them.

// An identity address as the node sends it.
const OWNER_HEX = /^[0-9a-f]{64}$/;

let contacts = [];
let identity = null;
let identityKey = null;
let contactsKey = null;
let contactPeersKey = null;
let preparedName = null;
let removeAsked = null;
let verifyLang = null;
let verifyKey = null;
let verifyPolling = false;
let verifyPausedUntil = 0;
const verifyHidden = new Set();

function contactOf(owner){
  return contacts.find(c => String(c.owner) === String(owner)) || null;
}

function contactOfPeer(p){
  return p && p.channel_owner ? contactOf(p.channel_owner) : null;
}

function contactMark(c){
  return c.verified
    ? `<span class="badge">✓ verified</span>`
    : `<span class="badge pending">not verified</span>`;
}

// Where a peer is. An onion service has no address: the node files the one
// it calls under a stand-in of 240.0.0.0/4, and a peer that called this
// wallet's own onion service comes in from this machine. Both read "via
// Tor", not as an address that means nothing; a call this node made to its
// own machine keeps its address. In a list of peers, an option then reads
// "via Tor · " followed by the start of the node id: a prefix of the
// translation tables.
function peerPlace(address, outbound){
  const a = String(address);
  const v4 = /^(\d+)\.\d+\.\d+\.\d+:\d+$/.exec(a);
  if (v4 && Number(v4[1]) >= 240) return "via Tor";
  if (/^\[100::/.test(a) || /^\[100:0:0:0:/.test(a)) return "via Tor";
  if (outbound !== true && (/^127\./.test(a) || /^\[::1\]:/.test(a))) return "via Tor";
  return a;
}

// What a refusal about names and contacts means. A message not listed here
// goes to the channel list, then is shown as it is.
function peopleProblem(message){
  const m = String(message);
  if (/words on this connection changed/i.test(m))
    return "The words changed on the screen: read the new words aloud together, then answer again.";
  if (/is already taken/i.test(m))
    return "This name is already taken.";
  if (/too close to/i.test(m))
    return "This name is too close to a name already registered: it could be mistaken for it.";
  if (/already holds/i.test(m))
    return "This wallet already holds three names, the most allowed.";
  if (/names open at block|not available on this network/i.test(m))
    return "Names are not open on this network yet.";
  if (/not a valid name/i.test(m))
    return "Not a valid name: 3 to 30 characters, lowercase letters, digits and hyphens, the hyphen neither first nor last.";
  if (/no name .* is registered/i.test(m))
    return "No one has registered this name.";
  if (/another contact already has this name/i.test(m))
    return "Another contact already has this name.";
  if (/cannot be used|imitate letters/i.test(m))
    return "This name cannot be used: it looks like another contact's, or imitates letters. Choose another.";
  if (/own identity/i.test(m))
    return "This is your own wallet.";
  if (/connect it first/i.test(m))
    return "This contact is not connected. Connect it first.";
  if (/cannot verify contacts/i.test(m))
    return "This contact runs an older version, which cannot verify contacts.";
  if (/no connected peer can say/i.test(m))
    return "None of your peers knows where this contact listens yet. Try again in a minute.";
  if (/nothing sits on the identity address/i.test(m))
    return "Nothing is left on your identity address.";
  if (/smaller than the fee/i.test(m))
    return "What is left on your identity address is smaller than the fee to bring it back.";
  if (/already under way|in progress/i.test(m))
    return "A verification is already under way with this contact.";
  if (/insufficient/i.test(m))
    return "Your available balance is too low for the price and its fee.";
  return channelProblem(m);
}

function peopleRefusal(title, e){
  const m = String(e && e.message !== undefined ? e.message : e);
  const plain = peopleProblem(m);
  const words = plain ? `<p class="help">${esc("Technical detail: " + m)}</p>` : "";
  return `<div class="warn"><h3>${esc(title)}</h3><p>${esc(plain || m)}</p>${html(words)}</div>`;
}

// The book and the identity, read with the channels. A node without them
// (no signing backend) shows the channels alone.
async function loadPeople(){
  try{
    const list = await call("contactlist");
    contacts = Array.isArray(list) ? list.filter(c => OWNER_HEX.test(String(c.owner))) : [];
  }catch(e){
    contacts = [];
  }
  try{
    identity = await call("channelidentity");
  }catch(e){
    identity = null;
  }
  paintContactPeers();
  paintIdentity();
}

// The channel in use with a contact, if any: the open one first. A channel
// is matched by the identity address its peer proved, kept by the node, so
// that it stays with its contact while the peer is offline.
function contactLink(c){
  const mine = channelList.filter(ch => !channelDone(ch) && channelOwner(ch) === String(c.owner));
  return mine.find(ch => String(ch.phase) === "open") || mine[0] || null;
}

// The connected peer behind a contact, whose channel session proved it.
function contactPeer(c){
  return channelPeers.find(p => channelSessionPeer(p) && String(p.channel_owner) === String(c.owner)) || null;
}

// One row of the list: the name, then the money in the channel, or what the
// next step is, in a word.
function contactRow(c){
  const o = String(c.owner);
  const ch = contactLink(c);
  const on = !selectedChannel && o === String(selectedOwner);
  let right;
  let gauge = "";
  if (ch && String(ch.phase) === "open" && !ch.behind){
    const can = channelSendable(ch);
    const cap = channelUsable(ch);
    let pct = cap && cap > 0n ? (can * 100n) / cap : 0n;
    if (pct > 100n) pct = 100n;
    right = `<span class="amount">${esc(shortQ21(can) + " / " + shortQ21(cap || 0n))}</span>`;
    gauge = `<span class="gauge" aria-hidden="true"><i style="width:${esc(pct.toString())}%"></i></span>`;
  } else if (ch){
    right = `<span class="state">${html(channelState(ch))}</span>`;
  } else if (!c.verified){
    right = `<span class="badge pending">to verify</span>`;
  } else if (!c.connected){
    right = `<span class="muted">not connected</span>`;
  } else {
    right = `<span class="muted">no channel</span>`;
  }
  return `<button type="button" class="contact${html(on ? " on" : "")}" data-select="${esc(o)}" aria-pressed="${html(on ? "true" : "false")}">
      <span class="line"><b translate="no">${esc(c.label)}</b>${html(right)}</span>${html(gauge)}</button>`;
}

// Rebuilt only when the book, a channel or the choice changes: a refresh
// must not move a button from under a finger.
function paintContacts(){
  const zone = document.getElementById("contact-rows");
  const links = contacts.map(c => {
    const ch = contactLink(c);
    return ch ? [String(ch.channel_id), String(ch.phase), String(channelSendable(ch)), !!ch.in_flight, !!ch.behind] : null;
  });
  const key = JSON.stringify([LANG, contacts, links, selectedOwner, selectedChannel]);
  if (key === contactsKey) return;
  contactsKey = key;
  if (!contacts.length){
    zone.innerHTML = `<p class="help">No contact yet. Find someone by their name, then check with them that it is really them.</p>`;
    return;
  }
  zone.innerHTML = contacts.map(contactRow).join("");
}

document.getElementById("contact-rows").addEventListener("click", ev => {
  const b = ev.target.closest("button[data-select]");
  if (!b || !OWNER_HEX.test(b.dataset.select)) return;
  selectPanel(b.dataset.select, null);
  // On a phone the panel is below the list: bring it into view.
  if (window.matchMedia && !window.matchMedia("(min-width:1000px)").matches)
    document.getElementById("channel-panel").scrollIntoView({block: "start"});
});

// The connected peers that are not contacts yet, for the form.
function paintContactPeers(){
  const field = document.getElementById("contact-peer-field");
  const free = channelPeers.filter(p => channelSessionPeer(p) && !contactOfPeer(p) && /^\d+$/.test(String(p.id)));
  const key = free.map(p => String(p.id) + "@" + String(p.address)).join(" ");
  if (key === contactPeersKey) return;
  contactPeersKey = key;
  const chosen = field.value;
  field.innerHTML = free.map(p =>
    `<option value="${esc(String(p.id))}">${esc(peerPlace(String(p.address), p.outbound))} · ${trunc(p.channel_session, 8)}</option>`
  ).join("");
  if (free.some(p => String(p.id) === chosen)) field.value = chosen;
  paintContactSource();
}

function paintContactSource(){
  const source = document.getElementById("contact-source-field").value;
  document.getElementById("contact-name-field").hidden = source !== "name";
  document.getElementById("contact-peer-field").hidden = source !== "peer";
  document.getElementById("contact-owner-field").hidden = source !== "owner";
  const help = document.getElementById("contact-source-help");
  if (source === "name")
    help.textContent = "The name they registered on the chain. The contact is pinned to the key that owns it, for good.";
  else if (source === "peer")
    help.textContent = document.getElementById("contact-peer-field").options.length
      ? "A peer connected right now, by the key its session proved."
      : "No connected peer to add: every connected peer is already a contact, or none is connected.";
  else
    help.textContent = "The identity address they gave you, starting with the network's prefix.";
}

document.getElementById("contact-source-field").addEventListener("change", paintContactSource);

document.getElementById("contact-add-form").addEventListener("submit", async ev => {
  ev.preventDefault();
  const refuse = m => {
    channelNote(`<div class="warn"><h3>Contact not added</h3><p>${esc(m)}</p></div>`);
  };
  const label = document.getElementById("contact-label-field").value.trim();
  if (!label) return refuse("Give this contact a name: the one you will see.");
  const source = document.getElementById("contact-source-field").value;
  let found;
  if (source === "name"){
    const n = document.getElementById("contact-name-field").value.trim();
    if (!n) return refuse("Enter the name they registered.");
    found = ',"name":' + JSON.stringify(n);
  } else if (source === "peer"){
    const id = document.getElementById("contact-peer-field").value;
    if (!/^\d+$/.test(id)) return refuse("Choose a connected peer.");
    found = ',"peer":' + id;
  } else {
    const o = document.getElementById("contact-owner-field").value.trim();
    if (!o) return refuse("Enter their identity address.");
    found = ',"owner":' + JSON.stringify(o);
  }
  try{
    const c = await call("contactadd", '{"label":' + JSON.stringify(label) + found + '}');
    document.getElementById("contact-label-field").value = "";
    document.getElementById("contact-name-field").value = "";
    document.getElementById("contact-owner-field").value = "";
    if (c && OWNER_HEX.test(String(c.owner))) selectedOwner = String(c.owner);
    selectedChannel = null;
    channelNote(`<div class="note"><h3>✓ Contact added</h3>
      <p>Verify it with words read aloud before paying it: until then, nothing proves who holds this identity.</p></div>`, "ok");
  }catch(e){
    channelNote(peopleRefusal("Contact not added", e));
  }
  loadChannels();
});

// --- Finding someone by the name they registered: the first step of the
// tab. The name is looked up on the chain; the contact is pinned to the key
// that owns it, for good.
let foundName = null;
let findSeq = 0;

document.getElementById("find-form").addEventListener("submit", async ev => {
  ev.preventDefault();
  const out = document.getElementById("find-result");
  foundName = null;
  const seq = ++findSeq;
  const typed = document.getElementById("find-field").value.trim().replace(/^@/, "").toLowerCase();
  if (!typed){
    out.innerHTML = `<p class="help">Type the name they gave you.</p>`;
    return;
  }
  let r;
  try{
    r = await call("namelookup", '{"name":' + JSON.stringify(typed) + '}');
  }catch(e){
    if (seq === findSeq) out.innerHTML = peopleRefusal("Not found", e);
    return;
  }
  // A slower answer to an earlier search must not replace this one.
  if (seq !== findSeq) return;
  if (r.registered !== true){
    out.innerHTML = r.pending === true
      ? `<div class="note"><h3>Being registered</h3><p>This name is being registered right now. Try again in a few minutes.</p></div>`
      : `<div class="warn"><h3>Not found</h3><p>No one has registered this name. Check the spelling with them.</p></div>`;
    return;
  }
  const first = String(r.name).charAt(0).toUpperCase();
  const card = `
    <div class="found">
      <span class="avatar" aria-hidden="true" translate="no">${esc(first)}</span>
      <div class="who"><b translate="no">${esc("@" + r.name)}</b><span>Registered on the chain</span></div>
    </div>`;
  if (identity && String(identity.identity_address) === String(r.owner_address)){
    out.innerHTML = html(card) + `<p class="help">This is your own name.</p>`;
    return;
  }
  if (contactOf(r.owner)){
    out.innerHTML = html(card) + `<p class="help">Already in your contacts.</p>`;
    return;
  }
  foundName = String(r.name);
  out.innerHTML = `${html(card)}
    <label for="find-label">Your name for this contact</label>
    <input type="text" id="find-label" maxlength="64" spellcheck="false" autocomplete="off" value="${esc(r.name)}">
    <div class="buttons"><button type="button" class="action" data-find-add>Add to my contacts</button></div>
    <div id="find-add-out"></div>`;
});

document.getElementById("find-result").addEventListener("click", async ev => {
  const b = ev.target.closest("button[data-find-add]");
  if (!b || !foundName) return;
  const out = document.getElementById("find-result");
  const label = document.getElementById("find-label").value.trim();
  if (!label){
    document.getElementById("find-add-out").innerHTML = `<div class="warn"><h3>Contact not added</h3><p>Give this contact a name: the one you will see.</p></div>`;
    return;
  }
  b.disabled = true;
  const seq = findSeq;
  const name = foundName;
  try{
    const c = await call("contactadd", '{"label":' + JSON.stringify(label) + ',"name":' + JSON.stringify(name) + '}');
    if (seq !== findSeq){ loadChannels(); return; }
    foundName = null;
    document.getElementById("find-field").value = "";
    out.innerHTML = "";
    // The new contact is the one the panel shows: its next step is there.
    if (c && OWNER_HEX.test(String(c.owner))){
      selectPanel(String(c.owner), null);
    }
    channelNote(`<div class="note"><h3>✓ Contact added</h3><p>Next: connect, then make sure it is really them with words read aloud.</p></div>`, "ok");
  }catch(e){
    if (seq === findSeq) out.innerHTML = peopleRefusal("Contact not added", e);
  }
  loadChannels();
});

// Words read aloud, started from the panel. They show in the box that stays
// in view on every tab.
async function startVerification(b){
  const o = b.dataset.verifyStart;
  const words = b.dataset.words === "6" ? 6 : 4;
  if (!OWNER_HEX.test(o)) return;
  b.disabled = true;
  try{
    await call("contactverify", '{"owner":' + JSON.stringify(o) + ',"words":' + words + '}');
    channelNote(`<div class="note"><h3>Verification started</h3><p>The words appear on both screens within a few seconds, in a box that stays in view.</p></div>`, "ok");
    verifyPausedUntil = 0;
    pollVerifications();
  }catch(e){
    channelNote(peopleRefusal("Verification not started", e));
  }finally{
    b.disabled = false;
  }
}

// --- The wallet's own names, on top of the tab: what people type to find
// it. Up to three; an empty place offers to take one.

function paintIdentity(){
  const body = document.getElementById("identity-body");
  const key = JSON.stringify([LANG, identity]);
  if (key === identityKey) return;
  identityKey = key;
  const list = document.getElementById("name-list");
  const form = document.getElementById("name-form");
  const title = document.getElementById("name-title");
  const lede = document.getElementById("name-lede");
  if (!identity || typeof identity.identity_address !== "string"){
    title.textContent = "My names";
    lede.textContent = "";
    body.innerHTML = `<p class="help">This wallet has no identity yet: it needs a backup code and the post-quantum signer.</p>`;
    list.innerHTML = "";
    form.hidden = true;
    return;
  }
  body.innerHTML = `
    <details class="fold">
      <summary>My identity address</summary>
      <div class="address"><span class="txt">${esc(identity.identity_address)}</span></div>
      <div class="buttons"><button type="button" class="flat" data-copy-identity>Copy</button></div>
      <p class="help">The long form of your names, for those who add you without them. It is not an address to pay: funds sent to it do not show in your balance.</p>
    </details>
    ${html(identityFunds())}`;
  const names = Array.isArray(identity.names) ? identity.names : [];
  const most = Number(identity.max_names) || 3;
  title.textContent = "My names · " + names.length + " of " + most;
  lede.textContent = names.length
    ? "The people close to you find you by typing one of these names."
    : "Choose your name: it is what the people close to you will type to find you. It is yours for life.";
  const filled = names.map(n => `<div class="slot"><b translate="no">${esc("@" + n.name)}</b>${html(n.pending
      ? `<span class="badge pending">${render(spinner())} pending</span>`
      : `<span class="badge">registered</span>`)}<button type="button" class="flat" data-copy-name="${esc(n.name)}">Copy</button></div>`);
  const empty = [];
  for (let i = names.length; i < most; i++){
    empty.push(i === 0
      ? `<button type="button" class="slot-add first" data-name-new>+ Create my name</button>`
      : `<button type="button" class="slot-add" data-name-new>+ Another name</button>`);
  }
  list.innerHTML = `<div class="slots">${html(filled.concat(empty).join(""))}</div>`;
  if (names.length >= most) form.hidden = true;
}

// What sits on the identity address — sent there by mistake, or left by a
// registration that did not go through — and the way back to the balance,
// its fee shown first.
function identityFunds(){
  const u = identity && identity.identity_balance ? channelUnits(identity.identity_balance) : null;
  if (u === null || u <= 0n) return "";
  return `<div class="warn">
      <h3>Funds on your identity address</h3>
      <div class="recap"><div class="l"><span class="k">On the identity address</span><span class="v">${esc(q21FromUnits(u))} Q21</span></div></div>
      <p>They do not count in your balance. The next name you register uses them first; or bring them back now, less a network fee.</p>
      <div class="buttons"><button type="button" class="secondary" data-identity-sweep>Bring them back to my balance…</button></div>
      <div data-identity-sweep-out></div>
    </div>`;
}

let preparedSweep = null;

document.getElementById("name-list").addEventListener("click", ev => {
  const b = ev.target.closest("button[data-copy-name]");
  if (b){ copyText("@" + b.dataset.copyName, b); return; }
  if (ev.target.closest("button[data-name-new]")){
    document.getElementById("name-form").hidden = false;
    document.getElementById("name-result").innerHTML = "";
    document.getElementById("name-field").focus();
  }
});

document.getElementById("name-cancel-button").addEventListener("click", () => {
  preparedName = null;
  document.getElementById("name-form").hidden = true;
  document.getElementById("name-result").innerHTML = "";
});

document.getElementById("identity-body").addEventListener("click", async ev => {
  const b = ev.target.closest("button[data-copy-identity]");
  if (b && identity){ copyText(String(identity.identity_address), b); return; }
  const out = document.querySelector("[data-identity-sweep-out]");
  if (ev.target.closest("button[data-sweep-back]")){ preparedSweep = null; if (out) out.innerHTML = ""; return; }
  const sweep = ev.target.closest("button[data-identity-sweep]");
  if (sweep && !channelBusy){
    // What comes back and what it costs, before anything leaves.
    preparedSweep = null;
    try{
      const r = await call("identitysweep", '{"preview":true}');
      preparedSweep = {fee: unitsOf(r.fee)};
      out.innerHTML = `<div class="recap">
          <div class="l"><span class="k">Back to your balance</span><span class="v">${esc(r.amount.q21)} Q21</span></div>
          <div class="l"><span class="k">Network fee</span><span class="v">${esc(r.fee.q21)} Q21</span></div>
        </div>
        <div class="buttons">
          <button type="button" class="secondary" data-sweep-back>Back</button>
          <button type="button" class="action" data-sweep-confirm>Bring them back</button>
        </div>`;
    }catch(e){
      out.innerHTML = peopleRefusal("Not brought back", e);
    }
    return;
  }
  const go = ev.target.closest("button[data-sweep-confirm]");
  if (!go || !preparedSweep || channelBusy) return;
  const p = preparedSweep;
  preparedSweep = null;
  channelBusy = true;
  go.disabled = true;
  try{
    // The fee confirmed is the most the node may take: a fee that rose in
    // between is refused, not paid.
    await call("identitysweep", '{"max_fee":' + p.fee.toString() + '}');
    out.innerHTML = `<div class="note"><h3>✓ On its way back</h3><p>It joins your balance once a block confirms it.</p></div>`;
  }catch(e){
    out.innerHTML = peopleRefusal("Not brought back", e);
  }finally{
    channelBusy = false;
  }
});

document.getElementById("name-form").addEventListener("submit", async ev => {
  ev.preventDefault();
  const out = document.getElementById("name-result");
  preparedName = null;
  const typed = document.getElementById("name-field").value.trim();
  if (!typed){
    out.innerHTML = `<div class="warn"><h3>Name not checked</h3><p>Enter the name you want.</p></div>`;
    return;
  }
  let c;
  try{
    c = await call("namecheck", '{"name":' + JSON.stringify(typed) + '}');
  }catch(e){
    out.innerHTML = peopleRefusal("Name not checked", e);
    return;
  }
  if (c.active !== true){
    const h = c.activation_height != null ? Number(c.activation_height) : NaN;
    out.innerHTML = Number.isSafeInteger(h)
      ? `<div class="note"><h3>Names are not open yet</h3><p>${esc("Names open at block " + h.toLocaleString(q21Locale()) + ".")}</p></div>`
      : `<div class="note"><h3>Names are not open yet</h3><p>No opening block has been set for this network yet.</p></div>`;
    return;
  }
  if (c.wallet_full === true){
    out.innerHTML = `<div class="warn"><h3>Name not checked</h3><p>This wallet already holds three names, the most allowed.</p></div>`;
    return;
  }
  if (c.available !== true){
    out.innerHTML = String(c.taken_by) === String(c.name)
      ? `<div class="warn"><h3>Name taken</h3><p>This name is already taken.</p></div>`
      : `<div class="warn"><h3>Name too close to another</h3><p>It could be mistaken for a name already registered:</p><p translate="no"><b>${esc(c.taken_by)}</b></p></div>`;
    return;
  }
  // The price, the network fee and the total, from the node, before anything
  // is sent.
  let p;
  try{
    p = await call("nameregister", '{"name":' + JSON.stringify(String(c.name)) + ',"preview":true}');
  }catch(e){
    out.innerHTML = peopleRefusal("Name not checked", e);
    return;
  }
  preparedName = {name: String(c.name), fee: unitsOf(p.fee)};
  out.innerHTML = `
    <div class="warn">
      <h3>The price is destroyed</h3>
      <p>No one receives it, not even a miner: it leaves the supply for good. The name is then yours for life, tied to this wallet's backup code. No one can take it from you, nor register a name that looks like it.</p>
      <p>Registering takes two transactions, confirmed in the next blocks.</p>
    </div>
    <div class="recap">
      <div class="l"><span class="k">Name to register</span><span class="v" translate="no">${esc(c.name)}</span></div>
      <div class="l"><span class="k">Price, destroyed</span><span class="v">${esc(p.price.q21)} Q21</span></div>
      <div class="l"><span class="k">Network fee</span><span class="v">${esc(p.fee.q21)} Q21</span></div>
      <div class="l total"><span class="k">Total debited</span><span class="v">${esc(p.total.q21)} Q21</span></div>
    </div>
    <div class="buttons">
      <button type="button" class="secondary" data-name-back>Back</button>
      <button type="button" class="action" data-name-confirm>Register for good</button>
    </div>`;
});

document.getElementById("name-result").addEventListener("click", async ev => {
  const out = document.getElementById("name-result");
  if (ev.target.closest("button[data-name-back]")){ preparedName = null; out.innerHTML = ""; return; }
  const b = ev.target.closest("button[data-name-confirm]");
  if (!b || !preparedName || channelBusy) return;
  const p = preparedName;
  preparedName = null;
  channelBusy = true;
  b.disabled = true;
  b.textContent = "Registering…";
  try{
    // The fee confirmed is the most the node may take.
    await call("nameregister", '{"name":' + JSON.stringify(p.name) + ',"max_fee":' + p.fee.toString() + '}');
    document.getElementById("name-field").value = "";
    document.getElementById("name-form").hidden = true;
    out.innerHTML = `<div class="note"><h3>✓ Registration sent</h3><p>The name shows as registered once a block confirms it, usually within a few minutes.</p></div>`;
    setTimeout(() => { if (!preparedName) out.innerHTML = ""; }, 15000);
  }catch(e){
    out.innerHTML = peopleRefusal("Name not registered", e);
  }finally{
    channelBusy = false;
    loadChannels();
  }
});

// --- Verifications: on any tab, since the other person is on the phone.

// One verification, not one connection: a second verification on the same
// connection draws other words, and must show even when the first was
// concluded and hidden.
function verifyId(v){
  const words = Array.isArray(v.words) ? v.words.join(" ") : "";
  return String(v.connection) + ":" + String(v.status) + ":" + words;
}

function verifyWith(v){
  if (v.label) return `<span translate="no">${esc(v.label)}</span>`;
  const p = channelPeers.find(x => String(x.id) === String(v.connection));
  return esc(p ? peerPlace(String(p.address), p.outbound) : "a peer");
}

function verifyCard(v){
  const conn = String(v.connection);
  const who = `<div class="recap"><div class="l"><span class="k">With</span><span class="v">${html(verifyWith(v))}</span></div></div>`;
  const status = String(v.status);
  if (status === "failed"){
    return `
      <div class="warn">
        <h3>The words did not match</h3>
        ${html(who)}
        <p>Do not pay this peer: someone may stand between the two of you. No other verification is accepted on this connection until it reconnects.</p>
        <div class="buttons"><button type="button" class="secondary" data-verify-hide="${esc(verifyId(v))}">Hide</button></div>
      </div>`;
  }
  if (status !== "ready" || !Array.isArray(v.words)){
    return `
      <div class="card">
        <h3><span class="badge pending">${render(spinner())} waiting</span> Verification under way</h3>
        ${html(who)}
        <p class="help">The two wallets are drawing the words together. They appear here within a few seconds.</p>
        <div class="buttons"><button type="button" class="flat" data-verify-hide="${esc(verifyId(v))}">Later</button></div>
      </div>`;
  }
  // The other wallet asked, and this one has no name for it: one click would
  // name the caller and mark it verified. Said plainly, and a tick asked for
  // before "The words match" (campaign 14, T5-4). "The words differ" stays
  // one click: refusing is always safe.
  // Keyed on a contact verified before, not on a name: a contact added a
  // minute ago through the name search, on the caller's own instructions, has
  // a name and is still a stranger (campaign 14, B4-1).
  const known = contactOf(String(v.owner));
  const unasked = v.initiator === false && !(known && known.verified) ? `
    <div class="warn">
      <h3>You did not start this verification</h3>
      <p>The other wallet asked for it. Go on only if you know this person and are talking with them now, face to face or on a call to or from a number you already had. The words prove the wallet belongs to the voice you hear; they cannot prove whose voice it is: a voice can be imitated. Q21 has no support desk, and nobody from the project verifies wallets.</p>
      <label class="assume"><input type="checkbox" data-verify-ack="${esc(conn)}"> I know this person, and we are face to face or on a call to or from a number I already had</label>
    </div>` : "";
  const label = v.label ? "" : `
    <label for="verify-label-${esc(conn)}">Your name for this contact</label>
    <input type="text" id="verify-label-${esc(conn)}" maxlength="64" spellcheck="false" autocomplete="off">`;
  return `
    <div class="card">
      <h3>Read these words aloud</h3>
      ${html(who)}
      ${html(unasked)}
      <ol class="words" translate="no">${html(v.words.map(w => `<li>${esc(w)}</li>`).join(""))}</ol>
      <p class="help">Both screens must show the same words, in the same order, in the same language. Read them to each other by phone or face to face.</p>
      <p class="help">Take turns: each of you must hear words you did not read yourself.</p>
      <div class="buttons">
        <button type="button" class="flat" data-verify-lang="en">EN</button>
        <button type="button" class="flat" data-verify-lang="fr">FR</button>
        <button type="button" class="flat" data-verify-lang="ja">JA</button>
      </div>
      ${html(label)}
      <div class="buttons">
        <button type="button" class="flat" data-verify-hide="${esc(verifyId(v))}">Later</button>
        <button type="button" class="secondary" data-verify-no="${esc(conn)}" data-verify-id="${esc(verifyId(v))}" data-verify-owner="${esc(String(v.owner))}" data-verify-wlang="${esc(String(v.lang))}">The words differ</button>
        <button type="button" class="action" data-verify-yes="${esc(conn)}" data-verify-id="${esc(verifyId(v))}" data-verify-owner="${esc(String(v.owner))}" data-verify-wlang="${esc(String(v.lang))}">The words match</button>
      </div>
      <div data-verify-out="${esc(conn)}"></div>
    </div>`;
}

function paintVerifications(list){
  const panel = document.getElementById("verify-panel");
  const shown = list.filter(v => /^\d+$/.test(String(v.connection)) && !verifyHidden.has(verifyId(v)));
  const key = JSON.stringify(shown.map(v => [v.connection, v.status, v.words, v.label]));
  if (key === verifyKey) return;
  verifyKey = key;
  panel.hidden = !shown.length;
  panel.innerHTML = shown.map(verifyCard).join("");
}

// Every three seconds while the page is in view. A node that cannot verify
// (no channels on this network yet, or no signer) is asked again a minute
// later, not at every round.
async function pollVerifications(){
  if (verifyPolling || document.hidden || Date.now() < verifyPausedUntil) return;
  verifyPolling = true;
  try{
    const lang = verifyLang || (LANG === "fr" || LANG === "ja" ? LANG : "en");
    const list = await call("verifications", '{"lang":' + JSON.stringify(lang) + '}');
    paintVerifications(Array.isArray(list) ? list : []);
  }catch(e){
    verifyPausedUntil = Date.now() + 60000;
    paintVerifications([]);
  }finally{
    verifyPolling = false;
  }
}

setInterval(pollVerifications, 3000);

document.getElementById("verify-panel").addEventListener("click", async ev => {
  const hide = ev.target.closest("button[data-verify-hide]");
  if (hide){
    verifyHidden.add(hide.dataset.verifyHide);
    verifyKey = null;
    pollVerifications();
    return;
  }
  const lang = ev.target.closest("button[data-verify-lang]");
  if (lang){
    verifyLang = ["en", "fr", "ja"].includes(lang.dataset.verifyLang) ? lang.dataset.verifyLang : null;
    verifyKey = null;
    pollVerifications();
    return;
  }
  const yes = ev.target.closest("button[data-verify-yes]");
  const no = ev.target.closest("button[data-verify-no]");
  const b = yes || no;
  if (!b) return;
  const conn = yes ? yes.dataset.verifyYes : no.dataset.verifyNo;
  if (!/^\d+$/.test(conn)) return;
  const out = document.querySelector(`[data-verify-out="${esc(conn)}"]`);
  const ack = document.querySelector(`input[data-verify-ack="${esc(conn)}"]`);
  if (yes && ack && !ack.checked){
    out.innerHTML = `<div class="warn"><h3>Not saved</h3><p>Tick the box first, or choose Later.</p></div>`;
    return;
  }
  let label = "";
  const field = document.getElementById("verify-label-" + conn);
  if (yes && field){
    label = field.value.trim();
    if (!label){
      out.innerHTML = `<div class="warn"><h3>Not saved</h3><p>Give this contact a name: the one you will see.</p></div>`;
      return;
    }
  }
  b.disabled = true;
  try{
    // The words and the identity on screen go with the answer: the node
    // refuses it if the connection now carries others.
    await call("contactconfirm", '{"connection":' + conn + ',"matched":' + (yes ? "true" : "false") +
                                 ',"seen":' + JSON.stringify(String(b.dataset.verifyId)) +
                                 ',"owner":' + JSON.stringify(String(b.dataset.verifyOwner)) +
                                 ',"lang":' + JSON.stringify(String(b.dataset.verifyWlang)) +
                                 (label ? ',"label":' + JSON.stringify(label) : "") + '}');
    if (yes){
      verifyHidden.add(String(yes.dataset.verifyId));
      channelNote(`<div class="note"><h3>✓ Contact verified</h3><p>Payments to this contact no longer ask for the extra tick.</p></div>`, "ok");
    }
  }catch(e){
    out.innerHTML = peopleRefusal("Not saved", e);
    b.disabled = false;
    return;
  }
  verifyKey = null;
  pollVerifications();
  loadChannels();
});

function assumeBlock(){
  return `<div class="warn">
      <h3>Not a verified contact</h3>
      <p>Nothing proves who is behind it. Check together first with the words read aloud.</p>
      <label class="assume"><input type="checkbox" data-assume> I know who it is</label>
    </div>`;
}

</script>
</body>
</html>
"##;

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    /// Extracts the content of the page's `<script>` block.
    fn script() -> &'static str {
        let start = PAGE.find("<script>").expect("script block") + "<script>".len();
        let end = PAGE.find("</script>").expect("end of script block");
        &PAGE[start..end]
    }

    /// One JSON line of the script, `const <name> = {...};`, decoded.
    fn json_constant(name: &str) -> crate::json::Json {
        let s = script();
        let head = format!("const {name} = ");
        let start = s.find(&head).expect("constant") + head.len();
        let end = start + s[start..].find('\n').expect("end of line");
        crate::json::parse(s[start..end].trim_end_matches(';')).expect("valid JSON")
    }

    /// The exact-match table of one language: English source -> translation.
    fn table(name: &str, lang: &str) -> BTreeMap<String, String> {
        match json_constant(name).get(lang) {
            Some(crate::json::Json::Object(entries)) => entries
                .iter()
                .map(|(k, v)| (k.clone(), v.as_str().expect("a string").to_string()))
                .collect(),
            _ => panic!("no {lang} table in {name}"),
        }
    }

    /// The page source as the engine sees its text: `&nbsp;` is a space, runs
    /// of white space collapse to one, and the joins of JavaScript string
    /// literals (`" + "`) disappear, so that a sentence split over several
    /// source lines reads in one piece.
    fn normalized_page() -> String {
        let p = page_without_tables()
            .replace("&nbsp;", " ")
            .replace('\u{a0}', " ");
        let p = p.split_whitespace().collect::<Vec<_>>().join(" ");
        p.replace("\" + \"", "")
            .replace("' + '", "")
            .replace("' + \"", "")
    }

    /// The page with its translation tables cut out.
    fn page_without_tables() -> String {
        let start = PAGE.find("const I18N = ").expect("tables");
        let last = PAGE.find("const I18N_PREFIXES = ").expect("prefixes");
        let end = last + PAGE[last..].find('\n').expect("end of tables");
        format!("{}{}", &PAGE[..start], &PAGE[end..])
    }

    #[test]
    fn the_page_loads_no_external_resource() {
        // A wallet page that calls a CDN tells it every time the wallet is
        // opened, and gives it the power to replace the code that handles the
        // funds. The check is crude but it catches the most likely mistake: a
        // font or a script added later.
        for forbidden in [
            "http://",
            "https://",
            "//cdn",
            "fonts.googleapis",
            "unpkg",
            "jsdelivr",
            "<img",
            "<iframe",
            "@import",
        ] {
            assert!(
                !PAGE.contains(forbidden),
                "the page references an external resource: {forbidden}"
            );
        }
    }

    #[test]
    fn the_page_is_well_formed() {
        assert!(PAGE.starts_with("<!doctype html>"));
        assert!(PAGE.trim_end().ends_with("</html>"));
        assert_eq!(
            PAGE.matches("<script").count(),
            PAGE.matches("</script>").count()
        );
        assert_eq!(
            PAGE.matches("<style").count(),
            PAGE.matches("</style>").count()
        );
        assert!(
            !PAGE.contains("@@"),
            "a template marker was left in the page"
        );
    }

    #[test]
    fn the_page_uses_the_phosphor_theme() {
        // One theme since the wallet V1 (decision of 27/12/2026): the
        // Phosphore identity, the same on every computer, whatever the
        // system's light or dark preference.
        let root = &PAGE[PAGE.find(":root{").expect(":root")..];
        let root = &root[..root.find('}').expect("end of :root")];
        assert!(
            root.contains("color-scheme: dark;"),
            "the page must ask for dark controls"
        );
        assert!(
            root.contains("--bg:#07090a;"),
            "the Phosphore ground is gone"
        );
        assert!(
            root.contains("--accent:#4bf29a;"),
            "the phosphor green is gone"
        );
        assert!(
            !PAGE.contains("prefers-color-scheme"),
            "a second theme came back: the identity would change with the system"
        );
    }

    /// What the wallet may write in the browser, and what it may not.
    ///
    /// # What changed, and why
    ///
    /// The rule was "no storage, ever". It had the merit of being simple, and
    /// it made the wallet unusable at the first refresh: the token lived in a
    /// variable, an F5 erased it, and the launcher had to be restarted. It
    /// happened to the first user, in front of a page that seemed frozen —
    /// everyone's reflex.
    ///
    /// So the session token is allowed in the browser's storage, and it alone.
    /// It is partitioned there by origin — hence by port, drawn at random on
    /// each launch — and it dies with the process that drew it: what the
    /// browser keeps afterwards opens nothing. It is not a key: the seed and
    /// the passphrase never leave the node.
    ///
    /// Since the launcher's link works only once, this storage must outlive
    /// the tab, or else closing it cuts the user off from their wallet until
    /// the restart: that is `localStorage`, through a single access point,
    /// under a single key. `indexedDB` and cookies remain forbidden.
    #[test]
    fn the_page_stores_only_the_session_token() {
        for forbidden in ["indexedDB.open", "document.cookie =", "localStorage["] {
            assert!(
                !PAGE.contains(forbidden),
                "the wallet stores something other than the token: {forbidden}"
            );
        }
        let s = script();
        // A single access point to durable storage, and a single key.
        assert_eq!(
            s.matches("window.localStorage").count(),
            1,
            "`localStorage` must only be touched by `storage()`"
        );
        assert!(
            !s.contains("localStorage."),
            "no direct access: everything goes through `storage()`"
        );
        assert!(s.contains("function storage(){"));
        assert!(
            s.contains("r.setItem(SESSION_KEY"),
            "the token must survive a refresh and the tab"
        );
        assert!(
            s.contains("r.removeItem(SESSION_KEY"),
            "a rejected token must be forgotten, not retried forever"
        );
        // The only other use of `sessionStorage` is the chosen language: it is
        // not a secret, and it need not outlive the tab.
        for occ in s.match_indices("sessionStorage.") {
            let rest = &s[occ.0..(occ.0 + 60).min(s.len())];
            assert!(
                rest.contains("q21-language"),
                "only the language choice goes through sessionStorage: {rest}"
            );
        }
        // Every read or write is guarded: a browser may refuse storage, and the
        // page must then work without it, not stop.
        let occurrences = s.matches("Storage.").count()
            + s.matches(".getItem(").count()
            + s.matches(".setItem(").count()
            + s.matches(".removeItem(").count();
        let guards = s.matches("try {").count();
        assert!(
            guards >= occurrences,
            "every storage access must be guarded: {occurrences} accesses, {guards} guards"
        );
    }

    /// A closed tab reopens as long as the program runs.
    ///
    /// The launcher's link works only once. Reopened from the history, the
    /// exchange fails: the page must then take back the token stored under
    /// this origin, without asking anything, and only show "this link has
    /// already been used" when there is none. An expired token is erased by
    /// the 401 that follows.
    #[test]
    fn a_reopened_tab_takes_back_the_stored_token() {
        let s = script();
        let failure = s
            .find("const kept = storedToken();\n  if (kept){ token = kept; return; }")
            .expect("recovery of the stored token");
        let message = s
            .find("showError(\"This link has already been used")
            .expect("message");
        assert!(failure < message, "the recovery comes before the message");
        assert!(
            s.contains("if (r.status === 401){\n    forgetToken();"),
            "a 401 must erase the stored token"
        );
    }

    /// The fragment carries the token, and must not survive being read.
    #[test]
    fn the_fragment_is_erased_after_reading() {
        let s = script();
        assert!(s.contains("location.hash.slice(1)"));
        assert!(s.contains(r#"history.replaceState(null, "", location.pathname)"#));
        // The erasing immediately follows the reading: nothing must be able to
        // slip in between and leave before the address bar is cleaned.
        let reading = s
            .find("location.hash.slice(1)")
            .expect("reading of the fragment");
        let erasing = s.find("history.replaceState").expect("erasing");
        assert!(
            erasing > reading && erasing - reading < 120,
            "erasing the fragment does not immediately follow reading it"
        );
    }

    /// The fragment is a one-time launch token, exchanged before any call.
    ///
    /// What the launcher puts in the address goes through the browser's
    /// command line: so it is no longer the session token, but a launch token
    /// that the page exchanges once. No call leaves before the exchange is
    /// done, or else the first one would leave without a token.
    #[test]
    fn the_fragment_is_a_launch_token_exchanged_before_any_call() {
        let s = script();
        assert!(s.contains("exchange = exchangeLaunchToken(v);"));
        assert!(
            !s.contains("keepToken(v);\n    return;"),
            "the fragment must no longer be kept as is"
        );
        assert!(s.contains("fetch(\"/session\""));
        let wait = s
            .find("if (exchange){ await exchange; exchange = null; }")
            .expect("wait");
        let call = s.find("async function call(").expect("call");
        assert!(wait > call && wait - call < 80, "the wait must open `call`");
    }

    /// Red-team campaign 9: a tab left open after the wallet stopped kept
    /// calling its port and showed whatever answered there as the wallet.
    /// The page keeps the run of its first answer and stops at any other,
    /// or at none; it never sends a failed call again.
    #[test]
    fn a_page_stops_at_an_answer_from_another_run() {
        let s = script();
        let call = s.find("async function call(").expect("call");
        let end = call + s[call..].find("\n}\n").expect("end of call");
        let body = &s[call..end];
        assert!(body.contains(r#"r.headers.get("X-Q21-Run")"#), "{body}");
        assert!(
            body.contains("if (!run || (runId !== null && run !== runId)){\n      endPage();"),
            "{body}"
        );
        assert!(body.contains("if (pageEnded) throw"), "{body}");
        assert!(
            body.contains("if (closing || now - unreachedSince >= UNREACHED_FOR_MS){"),
            "{body}"
        );
        // A failure streak is measured in time, not counted: the refresh
        // makes three calls at once (round 2 of red-team campaign 9).
        assert!(s.contains("const UNREACHED_FOR_MS = 4000;"));
        assert!(body.contains("unreachedSince = null;"), "{body}");
        assert_eq!(
            body.matches("await fetch(RPC").count(),
            1,
            "a call that failed may have been carried out: never sent again"
        );
        // The stopped page holds no token and no longer refreshes.
        let ended = s.find("function endPage(){").expect("endPage");
        let ended = &s[ended..ended + 400];
        assert!(ended.contains("clearInterval(heartbeat)"));
        assert!(ended.contains("forgetToken();"));
        // The close button sets `closing` before it stops the wallet: the
        // page that closed it shows its own goodbye, not the banner.
        let stop = s.find(r#"await call("stop");"#).expect("stop");
        let closing = s.find("closing = true;").expect("closing");
        assert!(closing < stop && stop - closing < 40);
        assert!(PAGE.contains(r#"<div id="ended" class="warn" hidden>"#));
        // The same id for every call is the server's side of the contract.
        assert!(crate::http::run_id().len() == 32);
    }

    /// The token is typed into the page, never into a browser dialog.
    #[test]
    fn the_token_is_asked_for_in_the_page() {
        assert!(PAGE.contains(r#"id="token-input""#));
        assert!(PAGE.contains(r#"type="password""#));
        assert!(PAGE.contains("Authorization"));
        assert!(PAGE.contains("Bearer"));
        assert!(
            !PAGE.contains("window.prompt") && !PAGE.contains("prompt("),
            "the token must be typed into a field of the page"
        );
        assert!(
            !PAGE.contains("location.search"),
            "the query string must never carry the token"
        );
    }

    /// The `innerHTML` insertion points escape by default.
    #[test]
    fn values_are_escaped_by_default() {
        assert!(PAGE.contains("const esc ="));
        assert!(PAGE.contains("const raw ="));
        assert!(PAGE.contains("const render ="));
        assert!(PAGE.contains("const html ="));
        assert!(PAGE.contains("&amp;"));
        assert!(PAGE.contains("&lt;"));
        assert!(PAGE.contains("${render(v)}"));
    }

    /// Every interpolation of a template literal declares itself.
    ///
    /// It escapes (`esc`, `trunc`), it renders a value whose type says whether
    /// it is markup (`render`), it assembles an already escaped fragment
    /// (`html`), or it splits an address (`chunks`). Nothing else. A field
    /// inserted as is would be an injection the day the node returned a string
    /// where the interface expected a number.
    #[test]
    fn no_interpolation_is_raw() {
        let s = script();
        let allowed = ["esc(", "render(", "html(", "trunc(", "chunks("];
        let bytes = s.as_bytes();
        let mut i = 0usize;
        let mut seen = 0usize;
        while let Some(p) = s[i..].find("${") {
            let start = i + p + 2;
            // Templates nest: the end of the interpolation is the brace that
            // balances, not the first one met.
            let mut depth = 1usize;
            let mut q = start;
            while q < bytes.len() && depth > 0 {
                match bytes[q] {
                    b'{' => depth += 1,
                    b'}' => depth -= 1,
                    _ => {}
                }
                q += 1;
            }
            assert_eq!(depth, 0, "unclosed interpolation");
            let expr = s[start..q - 1].trim();
            seen += 1;
            assert!(
                allowed.iter().any(|p| expr.starts_with(p)),
                "unescaped interpolation: {expr}"
            );
            i = start;
        }
        assert!(seen > 30, "too few interpolations examined: {seen}");
    }

    /// Monetary arithmetic never touches a float.
    ///
    /// # Why the test had to be refined
    ///
    /// It banned `toFixed` from the whole script. That was right as long as
    /// the page only displayed money; the mining rate and the block receiving
    /// speed are continuous, measured quantities, and rounding them is exactly
    /// what should be done — counting them in integers would say nothing more
    /// and read less well.
    ///
    /// The real invariant has not moved: **no float touches an amount**. The
    /// test now checks it line by line, looking for a `toFixed` next to a word
    /// of the monetary vocabulary. A `parseFloat` remains forbidden
    /// everywhere: it has no legitimate use here.
    #[test]
    fn no_float_on_an_amount() {
        let s = script();
        for forbidden in ["parseFloat", "Number(m.", "+ 0.5"] {
            assert!(
                !s.contains(forbidden),
                "an amount goes through a float: {forbidden}"
            );
        }
        // JSON field names and the page's own variable names.
        const MONEY: [&str; 9] = [
            "units",
            "q21",
            "balance",
            "amount",
            "fee",
            "spendable",
            "immature",
            "received",
            "sum",
        ];
        // The word must be a word, not a substring: "fee" hides in "feed",
        // and a test that refused a progress bar on the grounds that it talked
        // about money would be worse than useless.
        fn contains_word(line: &str, word: &str) -> bool {
            let boundary = |c: char| !c.is_alphanumeric() && c != '_';
            let mut from = 0;
            while let Some(i) = line[from..].find(word) {
                let d = from + i;
                let f = d + word.len();
                let before = line[..d].chars().next_back().is_none_or(boundary);
                let after = line[f..].chars().next().is_none_or(boundary);
                if before && after {
                    return true;
                }
                from = d + 1;
            }
            false
        }

        let mut seen = 0;
        for (n, line) in s.lines().enumerate() {
            if !line.contains("toFixed") {
                continue;
            }
            seen += 1;
            let low = line.to_lowercase();
            for word in MONEY {
                assert!(
                    !contains_word(&low, word),
                    "line {}: an amount goes through toFixed — {}",
                    n + 1,
                    line.trim()
                );
            }
        }
        assert!(seen > 0, "no toFixed: the test no longer checks anything");
        assert!(s.contains("BigInt"));
        assert!(s.contains("const UNITS_PER_Q21 = 100000000n;"));
    }

    /// The conversion of a Q21 input into units, checked twice.
    ///
    /// # Why both
    ///
    /// Reimplementing the algorithm in Rust and testing it proves nothing
    /// about the JavaScript actually served: the two copies can diverge
    /// without anything reporting it. Comparing the text of the JavaScript
    /// function with an expected literal proves the opposite — that the page
    /// does contain this algorithm — but says nothing of its correctness.
    ///
    /// So both are done: [`units_from_q21`] is the specification, tested on
    /// vectors; and the following test checks that the JavaScript served is
    /// its exact transcription, character for character. Touching one without
    /// the other breaks one of the two tests.
    fn units_from_q21(input: &str) -> Option<u128> {
        const UNITS_PER_Q21: u128 = 100_000_000;
        let t: String = input
            .trim()
            .chars()
            .filter(|c| !matches!(c, ' ' | '\u{a0}' | '\u{202f}' | '_'))
            .map(|c| if c == ',' { '.' } else { c })
            .collect();
        if t.is_empty() || t == "." {
            return None;
        }
        let mut points = 0;
        for c in t.chars() {
            match c {
                '0'..='9' => {}
                '.' => points += 1,
                _ => return None,
            }
        }
        if points > 1 {
            return None;
        }
        let (whole, frac) = match t.split_once('.') {
            Some((e, f)) => (if e.is_empty() { "0" } else { e }, f),
            None => (t.as_str(), ""),
        };
        if frac.len() > 8 {
            return None;
        }
        let padded = format!("{frac:0<8}");
        let e: u128 = whole.parse().ok()?;
        let f: u128 = padded.parse().ok()?;
        Some(e * UNITS_PER_Q21 + f)
    }

    #[test]
    fn the_q21_to_units_conversion_is_exact() {
        // The cases where a float gets it wrong: 0.1, 0.2, 0.3 have no exact
        // representation in IEEE 754, and 2,100,000,100,000,000 exceeds the
        // integer precision of a `double`.
        assert_eq!(units_from_q21("0.1"), Some(10_000_000));
        assert_eq!(units_from_q21("0.2"), Some(20_000_000));
        assert_eq!(units_from_q21("0.3"), Some(30_000_000));
        assert_eq!(units_from_q21("1"), Some(100_000_000));
        assert_eq!(units_from_q21("1."), Some(100_000_000));
        assert_eq!(units_from_q21(".5"), Some(50_000_000));
        assert_eq!(units_from_q21("0.00000001"), Some(1));
        assert_eq!(units_from_q21("0"), Some(0));
        assert_eq!(units_from_q21("0.00000000"), Some(0));
        assert_eq!(units_from_q21("13.847118"), Some(1_384_711_800));
        assert_eq!(units_from_q21("0.03802539"), Some(3_802_539));
        assert_eq!(units_from_q21("21000001"), Some(2_100_000_100_000_000));
        assert_eq!(
            units_from_q21("21000001.00000000"),
            Some(2_100_000_100_000_000)
        );
        // A thousands separator or a decimal comma must not produce an amount
        // different from the one that was typed.
        assert_eq!(units_from_q21("1 000.5"), Some(100_050_000_000));
        assert_eq!(units_from_q21("0,25"), Some(25_000_000));

        // Refusal, rather than a guessed amount.
        assert_eq!(units_from_q21(""), None);
        assert_eq!(units_from_q21("."), None);
        assert_eq!(units_from_q21("abc"), None);
        assert_eq!(units_from_q21("1.2.3"), None);
        assert_eq!(units_from_q21("-1"), None);
        assert_eq!(units_from_q21("1e8"), None);
        // Nine decimals: finer than the indivisible unit. Truncating silently
        // would mean sending something other than what is written.
        assert_eq!(units_from_q21("0.000000001"), None);
    }

    /// The page does contain this algorithm, and not a variant.
    #[test]
    fn the_javascript_contains_the_conversion_algorithm() {
        const EXPECTED: &str = r#"function unitsFromQ21(input){
  let t = String(input).trim().replace(/[ \u00a0\u202f_]/g, "").replace(",", ".");
  if (t === "" || t === ".") return null;
  if (!/^[0-9]*\.?[0-9]*$/.test(t)) return null;
  const p = t.split(".");
  const whole = p[0] === "" ? "0" : p[0];
  const frac = p.length > 1 ? p[1] : "";
  if (frac.length > 8) return null;
  const padded = (frac + "00000000").slice(0, 8);
  return BigInt(whole) * UNITS_PER_Q21 + BigInt(padded);
}"#;
        assert!(
            script().contains(EXPECTED),
            "the conversion function served is no longer the one tested above"
        );

        const BACK: &str = r#"function q21FromUnits(u){
  const n = BigInt(u);
  const e = n / UNITS_PER_Q21;
  const f = n % UNITS_PER_Q21;
  return e.toString() + "." + f.toString().padStart(8, "0");
}"#;
        assert!(script().contains(BACK), "the reverse formatting changed");
    }

    /// A payment cannot be made in a single click.
    #[test]
    fn a_payment_goes_through_a_confirmation_screen() {
        assert!(PAGE.contains(r#"id="confirmation""#));
        assert!(PAGE.contains("Confirm the payment"));
        assert!(PAGE.contains("Send now"));
        assert!(PAGE.contains(r#"id="recap""#));
        // The summary repeats the three quantities before the final send.
        assert!(PAGE.contains("Recipient"));
        assert!(PAGE.contains("Amount"));
        assert!(PAGE.contains("Fee"));
    }

    /// The integers of a payment leave as digits, without conversion.
    #[test]
    fn the_amount_sent_is_the_one_confirmed() {
        let s = script();
        assert!(s.contains(r#"',"units":' + p.amount.toString() +"#));
        assert!(s.contains(r#"',"fee":' + p.fee.toString() +"#));
    }

    /// An incomplete balance must say so.
    #[test]
    fn an_unsynced_balance_is_announced() {
        assert!(PAGE.contains("The displayed balance is incomplete"));
        assert!(PAGE.contains("sync.synced"));
        assert!(PAGE.contains("sync.blocks_remaining"));
    }

    /// The connection state can be read without telling colors apart.
    ///
    /// About one man in twelve has trouble telling green from red. A colored
    /// dot alone therefore says nothing to everyone; the word carries the
    /// state, the color only repeats it.
    #[test]
    fn the_connection_state_is_written_out() {
        let s = script();
        for word in ["\"Connected\"", "\"Syncing\"", "\"Offline\""] {
            assert!(s.contains(word), "state without a name: {word}");
        }
        // And that name is translated: once only "Connected" was, and the
        // badge of a wallet in another language showed the untranslated
        // "offline" state.
        let fr = table("I18N", "fr");
        let ja = table("I18N", "ja");
        for (en, ja_word) in [
            ("Offline", "オフライン"),
            ("Syncing", "同期中"),
            ("Connected", "接続済み"),
        ] {
            assert!(fr.contains_key(en), "no French for the state {en}");
            assert_eq!(
                ja.get(en).map(String::as_str),
                Some(ja_word),
                "Japanese for {en}"
            );
        }
        // The three states lead to three distinct colors, and red exists.
        for class in ["green", "orange", "red"] {
            assert!(
                PAGE.contains(&format!(".dot.{class}{{")),
                "color missing from the stylesheet: {class}"
            );
        }
        // The area is announced: going offline must be said, not only seen.
        assert!(PAGE.contains(r#"role="status" aria-live="polite""#));
        // And the state comes from the number of peers, not from a guess.
        assert!(s.contains("const peers = Number(sync.peers);"));
        assert!(s.contains(r#"peers === 0 ? "off""#));
    }

    /// Catching up with the chain shows, with real progress.
    #[test]
    fn catching_up_with_the_chain_is_visible() {
        let s = script();
        assert!(PAGE.contains("Catching up on chain history"));
        assert!(
            PAGE.contains(r#"class="spinner""#),
            "nothing spins while waiting"
        );
        // The bar follows the real height, it is not decorative.
        assert!(s.contains(r#"document.getElementById("catchup-bar").style.width"#));
        assert!(s.contains("(here / there) * 100"));
        // Without a measured speed, no duration is announced.
        assert!(
            s.contains(r#"return "time left unknown""#),
            "a duration is announced before it has been measured"
        );
        // The "nobody to ask" case has its own title: a bar that does not move
        // without explanation reads as a failure.
        assert!(PAGE.contains("Waiting for a computer to ask for the chain"));
    }

    /// The page never claims to know that a restore is in progress.
    ///
    /// The node does not know it. The line that speaks to whoever has just
    /// restored is therefore phrased as a condition, and it stays true in both
    /// cases.
    #[test]
    fn a_restore_is_mentioned_without_being_claimed() {
        assert!(PAGE.contains("If you have just restored a wallet"));
        assert!(
            !PAGE.contains("Restore in progress") || PAGE.contains("If you have just"),
            "the page claims a restore it cannot observe"
        );
        // It only speaks to a wallet that has derived almost nothing.
        assert!(script().contains("Number(balance.derived_addresses) > 2"));
    }

    /// A truncated history must say so.
    #[test]
    fn a_partial_history_is_announced() {
        assert!(PAGE.contains("complete_history"));
        assert!(PAGE.contains("Partial history"));
        assert!(PAGE.contains("scanned_from_height"));
        // The node's note is shown as is, not summarized.
        assert!(PAGE.contains("esc(h.note)"));
    }

    /// The history box explains the change given back, and nothing else.
    ///
    /// # What it used to say
    ///
    /// "What this column does not say": the amount sent was not computed. The
    /// node now computes it, and the box that still claimed otherwise was
    /// lying to its reader. What remains to explain is the opposite: why
    /// "received" and "sent" both appear on the row of a payment.
    #[test]
    fn the_box_explains_the_change() {
        assert!(
            !PAGE.contains("What this column does not say"),
            "the old box still claims the amount sent is not computed"
        );
        assert!(!PAGE.contains("the amount sent is not computed"));
        assert!(PAGE.contains("Change, in grey"));
        assert!(PAGE.contains("like a bill handed back"));
        // On a payment, the change is not shown as money received: grey,
        // without a plus sign.
        let cell = &script()[script().find("function receivedCell(").expect("the cell")..];
        let cell = &cell[..cell.find("\n}").expect("its end")];
        assert!(cell.contains(r#"if (m.net_out) return raw(`<span class="change">"#));
        assert!(PAGE.contains("BigInt(m.received.units) > 0n && !m.net_out"));
        // It only shows when there is a payment to explain.
        assert!(PAGE.contains(r#"h.movements.some(m => m.kind === "send")"#));
        // A partial resolution says so, rather than passing for exact.
        assert!(PAGE.contains("amounts_out_all_resolved === false"));
        assert!(PAGE.contains("Amounts sent incomplete"));
    }

    /// The "sent" column exists, and does not give a floor for a fact.
    #[test]
    fn the_sent_column_exists_and_admits_its_uncertainty() {
        assert!(PAGE.contains("<th>Sent</th>"));
        // The cell is fed by the node's field, not guessed.
        assert!(PAGE.contains("m.net_out.q21"));
        assert!(PAGE.contains("render(outCell(m))"));
        // Without a payment, no figure: a dash, never a zero.
        assert!(PAGE.contains(r#"if (!m.net_out) return raw(`<span class="empty">—</span>`);"#));
        // The node's flag is consulted, and it decides the mark shown.
        assert!(
            PAGE.contains("m.amount_out_known === false"),
            "the page shows the amount sent without checking it is complete"
        );
        assert!(PAGE.contains(r#"esc("≥ " + m.net_out.q21)"#));
        // The table does have one more column than before.
        let head = PAGE
            .find("<thead><tr><th>Type</th>")
            .expect("header of the history");
        let end = PAGE[head..].find("</tr>").expect("end of the header");
        assert_eq!(PAGE[head..head + end].matches("<th>").count(), 7);
        assert!(PAGE.contains(r#"colspan="7""#));
    }

    /// A payment shows at once, and says it is not confirmed.
    ///
    /// The silence between the payment and the block was the worst moment of
    /// the wallet: the balance dropped, the activity stayed empty, and the
    /// user believed their money lost. Three things fill it, and this test
    /// locks them in: the row carries a "pending" mark, a disc spins to say
    /// that work is going on, and the height stays a dash rather than a zero
    /// that would designate the genesis block.
    #[test]
    fn a_pending_transaction_shows_and_says_it_is_unconfirmed() {
        assert!(
            PAGE.contains("m.pending"),
            "the history ignores the mempool"
        );
        assert!(PAGE.contains("pending</span>"), "no \"pending\" mark");
        assert!(PAGE.contains("function spinner()"), "no progress indicator");
        assert!(PAGE.contains(".spin-dot{"), "the disc has no style");
        assert!(
            PAGE.contains("@keyframes spinning"),
            "the disc does not spin"
        );
        // A permanent animation must be able to be turned off: it is an
        // accessibility requirement, not a preference.
        assert!(
            PAGE.contains("prefers-reduced-motion"),
            "the animation ignores the system setting"
        );
        // The height of a transaction that is in no block does not exist.
        assert!(
            PAGE.contains(r#"esc(m.pending ? "—" : m.height)"#),
            "a pending transaction would show a height it does not have"
        );
    }

    /// Mining memory is shown: it is the whole point of the method.
    ///
    /// Q21 mines with a table that must fit in RAM and that grows by 5%
    /// every 71 days. It is what makes a specialized machine pointless — one
    /// does not etch memory into silicon. Not showing it amounted to hiding
    /// the only quantity that explains why this mining stays within everyone's
    /// reach.
    #[test]
    fn the_mining_screen_shows_the_memory_in_use() {
        assert!(PAGE.contains("Mining memory"), "memory tile missing");
        assert!(PAGE.contains("mining-memory"), "memory value missing");
        assert!(
            PAGE.contains("state.memory_bytes"),
            "the memory is not read from the node"
        );
        // In gibibytes, not gigabytes: that is how a memory stick is counted.
        assert!(PAGE.contains("GiB"), "the memory unit is not the right one");
        assert!(
            PAGE.contains("it grows a little about every 2 months"),
            "nothing says the table grows"
        );
    }

    /// The activity can be filtered, and keeps itself up to date.
    ///
    /// Two gaps reported in use. A transaction received showed as "pending"
    /// and **stayed there**: one had to switch tabs and come back to see it
    /// confirmed. And with a few dozen mining rewards, the day's only
    /// transfer got lost in the middle.
    #[test]
    fn the_activity_filters_and_refreshes_itself() {
        for expected in [
            "activity-filters",
            r#"data-filter="mining""#,
            r#"data-filter="receive""#,
            r#"data-filter="send""#,
            "function matchesFilter(",
        ] {
            assert!(
                PAGE.contains(expected),
                "filter element missing: {expected}"
            );
        }
        // The refresh only runs if the screen is visible: a wallet left open on
        // the balance must not make the node read the chain again.
        assert!(
            PAGE.contains(
                r#"if (!document.getElementById("view-activity").hidden) loadActivity();"#
            ),
            "the activity refreshes even when hidden, or not at all"
        );
        // Two overlapping rounds would read the chain twice for nothing.
        assert!(
            PAGE.contains("if (activityLoading && !chosen) return;"),
            "nothing prevents two simultaneous reads"
        );
        // The filter asks nothing new of the node: it replays the display.
        assert!(PAGE.contains("h.movements.filter(matchesFilter)"));
    }

    /// An immature amount says **when** it will be released.
    ///
    /// # What the lack of this answer cost
    ///
    /// The tile announced "awaiting maturity: 3.05 Q21" and stopped there. A
    /// miner thus saw their earnings rise for half an hour and their available
    /// balance stay at zero, with no time reference at all. The question one
    /// asks in front of a locked balance is not "how much", it is "when" —
    /// and the page did not answer it.
    #[test]
    fn an_immature_amount_announces_its_release_date() {
        assert!(
            PAGE.contains("next_maturity_blocks"),
            "the balance does not read the next release"
        );
        assert!(
            PAGE.contains("next release"),
            "the balance does not announce it"
        );
        assert!(
            PAGE.contains("available in"),
            "the history does not announce the due date"
        );
        assert!(
            PAGE.contains("function blocksDuration("),
            "no translation of blocks into time"
        );
        // The interval comes from the node: copying it into the page would
        // freeze it by hand, and make it lie the day it changes.
        assert!(
            PAGE.contains("info.target_interval_seconds"),
            "the block interval is copied instead of being asked for"
        );
        assert!(
            PAGE.contains("chainInfo.coinbase_maturity"),
            "the maturity is copied instead of being asked for"
        );
    }

    /// The "Receive" page tucks away the mining addresses.
    ///
    /// A miner owns a thousand of them after a few days, and has handed out
    /// only two. Showing them all at the same level drowned the two that
    /// matter; two users asked "why do I have so many addresses". Only the
    /// requested or named ones are shown, a search goes through everything,
    /// and a button unfolds the rest.
    #[test]
    fn the_receive_page_tucks_away_mining_addresses() {
        assert!(
            PAGE.contains("function isShown(e)"),
            "no requested/mining sorting"
        );
        assert!(
            PAGE.contains("e.requested || e.label"),
            "the criterion is not the right one"
        );
        assert!(
            PAGE.contains("mining-addresses-button"),
            "no button to unfold the mining addresses"
        );
        assert!(
            PAGE.contains("(f || bookAll) ? book : book.filter(isShown)"),
            "a search must go through the whole address book"
        );
        // A new address joins the address book and opens its name field.
        assert!(
            PAGE.contains("const fresh = book.find(e => e.address === a.address)"),
            "the new address is not taken into the address book"
        );
    }

    /// The chain's pace is not shown in a unit where it is worth zero.
    ///
    /// The tile announced "blocks received per second". One block every two
    /// minutes makes 0.008 per second: so it showed "0" permanently, on a
    /// perfectly healthy network. Two users read it as their machine receiving
    /// nothing. A figure that is always zero does not inform, it worries.
    #[test]
    fn the_chain_pace_is_given_in_minutes_per_block() {
        // Since 0.5.6: when the last block came, read in the chain, so the
        // figure is right as soon as the page opens.
        assert!(PAGE.contains("Last block"), "the tile is not renamed");
        assert!(PAGE.contains("function paintPace("));
        assert!(PAGE.contains("state.tip_time") && PAGE.contains("state.mean_block_seconds"));
        assert!(
            PAGE.contains(r#""The last 10 blocks came about every ""#),
            "the cadence is not expressed in minutes per block"
        );
        assert!(
            !PAGE.contains("per second, from the network"),
            "the old unit, always zero, is still there"
        );
        // Catching up keeps blocks per second: there, they come by the dozen
        // and it is the useful unit.
        assert!(PAGE.contains("Catching up with the network"));
    }

    /// An unreadable block is reported, and told apart from a truncated
    /// history.
    ///
    /// Confusing them made someone believe a transfer had vanished: one is an
    /// incident to repair, the other a harmless setting.
    #[test]
    fn an_unreadable_block_is_not_confused_with_a_short_window() {
        assert!(PAGE.contains("unreadable_blocks"), "the count is not read");
        assert!(
            PAGE.contains("history incomplete"),
            "the incident is not named"
        );
        assert!(
            PAGE.contains("Your funds are not lost"),
            "nothing reassures on the point that matters"
        );
        assert!(
            PAGE.contains("request these blocks from the network again"),
            "nothing says what to do"
        );
    }

    /// The address book: search, name, and go back beyond the latest ones.
    ///
    /// With four hundred derived addresses, a list cut to the twenty-five
    /// most recent is no longer a list: it is a wall. Three things open it up
    /// again, and this test locks them in.
    #[test]
    fn the_address_book_can_be_searched_named_and_unrolled() {
        for expected in [
            "address-filter",
            "Search your addresses",
            "more-button",
            "Show more",
            "function matches(",
            "function renderBook(",
            "data-name=",
            "data-save=",
            "setaddresslabel",
        ] {
            assert!(
                PAGE.contains(expected),
                "address book element missing: {expected}"
            );
        }
        // The number can be searched as "12" as well as "#12": the user is
        // not made to guess the expected form.
        assert!(
            PAGE.contains(r##"("#" + num) === f"##),
            "the number cannot be searched with its hash sign"
        );
        // A new search starts over from the top: keeping the previous one's
        // pagination would make results disappear for no visible reason.
        assert!(
            PAGE.contains("bookShown = ADDRESSES_SHOWN;"),
            "the pagination is not reset when the search changes"
        );
        // The name is local: the page must say so, or one will believe it goes
        // along with the payment.
        assert!(
            PAGE.contains("visible only to you"),
            "nothing says the name stays on this machine"
        );
        // A single listener for the whole list: the rows are rebuilt on each
        // refresh.
        assert!(PAGE.contains(r#"document.getElementById("address-list").addEventListener"#));
    }

    /// A reference is shown in full, and copied with one click.
    ///
    /// It used to be cut at twenty characters. Enough to recognize it, not
    /// to carry it into the explorer's search — and nothing said that
    /// forty-four were missing.
    #[test]
    fn a_reference_is_full_and_copyable() {
        // Shown as its beginning and its end, on one line that never gets
        // squeezed to two characters a line; the whole hash is in the
        // tooltip and in the copy button.
        assert!(
            PAGE.contains(
                r#"<span class="short" title="${esc(m.txid)}">${esc(shortRef(m.txid))}</span>"#
            ),
            "the reference is no longer readable on one line"
        );
        assert!(
            PAGE.contains(r#"data-ref="${esc(m.txid)}""#),
            "the copy button lost the full hash"
        );
        assert!(
            !PAGE.contains("trunc(m.txid"),
            "the history cuts the reference with trunc"
        );
        assert!(
            !PAGE.contains("trunc(info.tip"),
            "the hash of the latest block is still cut"
        );
        assert!(PAGE.contains(r#"button.copy[data-ref]"#), "no copy button");
        assert!(
            PAGE.contains("td.ref{"),
            "the reference column has no style"
        );
        assert!(PAGE.contains("td.ref .short{display:block;white-space:nowrap"));
        // A full hash elsewhere (tiles) can still wrap.
        assert!(
            PAGE.contains("white-space:normal;word-break:break-all"),
            "the hash cannot wrap"
        );
        // The listener is attached once on the container, not per row: the
        // rows are rebuilt on each refresh.
        assert!(
            PAGE.contains(r#"for (const zone of ["movements", "chain-tiles"])"#),
            "the copy listeners would pile up on each refresh"
        );
    }

    /// After a successful payment, the user is taken to their transaction.
    #[test]
    fn a_successful_payment_leads_to_the_activity() {
        assert!(
            PAGE.contains(r#"show("activity")"#),
            "the payment does not switch to the activity"
        );
    }

    /// The network page places the user's machine within the whole.
    ///
    /// "Network power" alone does not answer the question one asks, which is
    /// "what share is mine". The two figures side by side answer it at a
    /// glance.
    #[test]
    fn the_network_page_shows_the_machine_and_the_whole() {
        for expected in [
            "Your machine",
            "network-mine",
            "network-share",
            "Computers connected to yours",
        ] {
            assert!(PAGE.contains(expected), "missing tile: {expected}");
        }
        // The address book of peers, once shown as "machines known to the
        // network", was removed: it was a list of learned addresses, not a
        // count of the network, and presenting it that way lied by shortcut.
        // Its tile's absence is checked by its identifier, not by its label.
        for removed in ["network-book", "network-window"] {
            assert!(
                !PAGE.contains(removed),
                "a tile removed from the network view is back: {removed}"
            );
        }
        // The refusal to count miners does not move.
        assert!(PAGE.contains("Why we don't tell you"));
    }

    /// The post-quantum scheme is named, with its standard and its level.
    #[test]
    fn the_page_names_the_signature_scheme() {
        assert!(PAGE.contains("ML-DSA-87"));
        assert!(PAGE.contains("FIPS&nbsp;204"));
        assert!(PAGE.contains("level&nbsp;5"));
        assert!(PAGE.contains("getwalletinfo"));
    }

    /// The five views exist and can be reached.
    #[test]
    fn the_five_views_exist() {
        for v in ["balance", "receive", "send", "activity", "info"] {
            assert!(
                PAGE.contains(&format!(r#"id="view-{v}""#)),
                "missing view: {v}"
            );
            assert!(
                PAGE.contains(&format!(r#"data-view="{v}""#)),
                "missing tab: {v}"
            );
        }
    }

    /// The wallet closes with a button, not only with Ctrl-C.
    ///
    /// The defect locked out here: the only possible stop was Ctrl-C in the
    /// launcher's window. On Windows, the command interpreter then asks its
    /// own question — "Terminate batch job (Y/N)?" — which the first user
    /// read as a crash, to the point of no longer daring to stop their wallet.
    #[test]
    fn the_wallet_closes_with_a_button() {
        assert!(
            PAGE.contains(r#"id="close-button""#),
            "no close button in the page"
        );
        let s = script();
        assert!(
            s.contains(r#"call("stop")"#),
            "the button does not call the shutdown method"
        );
        // Without this, the page would show "Node unreachable" a few seconds
        // after a successful shutdown: the heartbeat would keep querying a
        // node one has just turned off oneself.
        assert!(
            s.contains("clearInterval(heartbeat)"),
            "the refresh heartbeat survives the shutdown"
        );
        // Two clicks: stopping by mistake forces a restart of everything.
        assert!(
            s.contains("closeConfirmed"),
            "the wallet closes in a single click"
        );
        // Windows' question is explained where it comes up.
        assert!(
            PAGE.contains("Terminate batch job"),
            "the page does not explain the question Windows asks after a Ctrl-C"
        );
    }

    /// The eight views exist: mining, the network and the payment channels
    /// are among them.
    ///
    /// The first version of this test counted five. It is extended, not
    /// replaced: a view that disappears is a regression, a view that is added
    /// must be declared here.
    #[test]
    fn the_eight_views_exist() {
        for v in [
            "balance", "mine", "receive", "network", "send", "channels", "activity", "info",
        ] {
            assert!(
                PAGE.contains(&format!(r#"id="view-{v}""#)),
                "view missing from the markup: {v}"
            );
            assert!(
                PAGE.contains(&format!(r#"data-view="{v}""#)),
                "view missing from the navigation: {v}"
            );
        }
        assert!(
            script().contains(
                r#"const VIEWS = ["balance","mine","receive","network","send","channels","activity","info"];"#
            ),
            "the script's list of views does not match the markup"
        );
    }

    /// The version shown comes from the node, not from the page.
    ///
    /// A version written into the markup would be right the day it was
    /// written and wrong at the next release — and it is precisely when it is
    /// wrong that one looks it up. It must come from `getinfo`, the only
    /// source entitled to say what the program is.
    #[test]
    fn the_version_shown_comes_from_the_node() {
        let s = script();
        assert!(
            s.contains(r#"tile("Program version", "q21 " + info.version"#),
            "the version is no longer read from the node's answer"
        );
        assert!(
            !PAGE.contains(&format!("q21 {}", env!("CARGO_PKG_VERSION"))),
            "the version is hard-coded in the page: it will lie at the next \
             release"
        );
    }

    /// A node without peers says **why**, and what to do.
    ///
    /// Two opposite states used to look the same: "I have nobody's address"
    /// and "I knocked, nobody opened". The first is fixed in two lines, the
    /// second is not — and the newcomer, not knowing which one is in front of
    /// them, concludes that the network is dead. The page must therefore read
    /// `configured_bootstrap` and say, when it applies, which file to create
    /// and what it must contain.
    #[test]
    fn a_node_without_bootstrap_says_what_to_do() {
        let s = script();
        assert!(
            s.contains("Number(info.configured_bootstrap) === 0"),
            "the page no longer tells \"no address\" from \"nobody opens\""
        );
        assert!(
            s.contains("No bootstrap address: this node is not looking for anyone"),
            "the title naming the cause is gone"
        );
        // The instruction must be complete: the file, the line to put in it,
        // and the guide. A message that names the problem without giving the
        // action is hardly better than the old one.
        for piece in [
            "q21-data/bootstrap.txt",
            "bootstrap.q21.dev:21121",
            "JOIN.md",
        ] {
            assert!(
                s.contains(piece),
                "the help message no longer contains: {piece}"
            );
        }
        // And it does not promise the return of the funds at the end of a step
        // that cannot start.
        assert!(
            s.contains("blind || Number(balance.derived_addresses) > 2"),
            "the restore line still promises funds to a blind node"
        );
    }

    /// Mining is controlled from the page, and nothing else can control it.
    #[test]
    fn mining_is_controlled_from_the_page() {
        let s = script();
        assert!(
            s.contains(r#"call("setmining", {active: want})"#),
            "no switch"
        );
        assert!(s.contains(r#"call("getmining")"#), "no state reading");
        // The button reflects the state returned by the node, never the
        // assumed state: showing "on" on the strength of a click would make
        // the page lie if the node refused.
        assert!(
            s.contains("paintMining(await call(\"setmining\""),
            "the mining display does not follow the node's answer"
        );
        // A node without a wallet cannot mine: the button is disabled.
        assert!(
            s.contains("b.disabled = !state.possible"),
            "button always enabled"
        );
    }

    /// The rate chart builds its markup only from numbers.
    ///
    /// It is the only place in the page where SVG is written on the fly. If a
    /// value coming from the node could slip in as is, it would enter as
    /// markup.
    #[test]
    fn the_sparkline_only_receives_numbers() {
        let s = script();
        let d = s
            .find("function sparkline(")
            .expect("the sparkline function");
        let f = s[d..].find("\n}").expect("its end") + d;
        let body = &s[d..f];
        assert!(
            body.contains("toFixed(1)"),
            "the coordinates are not forced to numbers"
        );
        for forbidden in ["esc(", "state.", "address"] {
            assert!(
                !body.contains(forbidden),
                "non-numeric value in the sparkline: {forbidden}"
            );
        }
    }

    /// The address list escapes every address, twice.
    ///
    /// An address arrives from the node. It is written in the visible text
    /// **and** in a `data-` attribute, and both paths must be escaped: a badly
    /// closed attribute is an injection just like an element.
    #[test]
    fn the_address_list_escapes_everything() {
        let s = script();
        let d = s
            .find("function renderBook(")
            .expect("the rendering function");
        let f = s[d..].find("\n}").expect("its end") + d;
        let body = &s[d..f];
        // Three times: in the visible text, in the copy button's attribute,
        // and in the explorer link. A badly closed attribute is an injection
        // just like an element.
        assert_eq!(
            body.matches("esc(a)").count(),
            3,
            "an address enters the page without going through esc"
        );
        assert!(
            body.contains("const a = String(e.address)"),
            "the address must be converted to a string before being escaped"
        );
        // The name comes from the user, but it may have been typed elsewhere —
        // a restored wallet, a copied file. It is escaped like everything else,
        // in the text and in the field's value.
        assert!(
            body.contains("esc(String(e.label))"),
            "a label enters the text without escaping"
        );
        assert!(
            body.contains(r#"esc(String(e.label || ""))"#),
            "a label enters an attribute without escaping"
        );
        let dl = s
            .find("async function listAddresses(")
            .expect("the loading function");
        let fl = s[dl..].find("\n}").expect("its end") + dl;
        assert!(
            s[dl..fl].contains("esc(e.message)"),
            "an error message from the node enters without escaping"
        );
    }

    /// The receiving speed is computed in the page, not in the node.
    #[test]
    fn the_sync_speed_is_a_local_derivative() {
        let s = script();
        assert!(s.contains("function pulse(sync)"), "no pulse computation");
        assert!(
            s.contains("blockSpeed = blockSpeed * 0.6"),
            "the speed is not smoothed: it would jump at every round"
        );
        // It must not be asked of the node: that would be more shared state in
        // a program that handles funds.
        assert!(
            !s.contains("network_speed") && !s.contains("getspeed"),
            "the speed is asked of the node when it is derived here"
        );
    }

    /// The network view never claims to count the miners.
    ///
    /// It is a property of substance, not of presentation: a made-up figure
    /// would be worse than no figure, and the temptation will come back.
    #[test]
    fn the_network_view_does_not_count_miners() {
        let s = script();
        assert!(
            s.contains(r#"call("getnetworkhashrate")"#),
            "the view does not query the node"
        );
        // The page shows what your machine does and why it does not count the
        // miners — never a made-up number of miners.
        assert!(
            PAGE.contains("Your machine"),
            "the page does not show what your machine does"
        );
        assert!(
            PAGE.contains("Why we don't tell you"),
            "the page does not say why it does not count miners"
        );
        // And without a local measure, no share is made up.
        assert!(
            s.contains("mine > 0 && rate > 0"),
            "the share is computed even without a known local rate"
        );
    }

    /// The page's vocabulary is that of a beginner.
    ///
    /// "Height", "derived addresses", "spendable", "immature" are the
    /// protocol's words. They are accurate and they mean nothing to anyone.
    /// This test locks in the plain-language labels: bringing the jargon back
    /// would require changing it, hence deciding to.
    #[test]
    fn the_page_speaks_everyone_s_language() {
        for jargon in ["Height", "Derived addresses", "Spendable"] {
            assert!(
                !PAGE.contains(&format!(">{jargon}<")) && !PAGE.contains(&format!("\"{jargon}\"")),
                "jargon brought back as a label: {jargon}"
            );
        }
        for plain in [
            "Blocks verified",
            "Your addresses",
            "Available",
            "Awaiting maturity",
        ] {
            assert!(PAGE.contains(plain), "plain label lost: {plain}");
        }
        // Since 0.5.6 the protocol's word "derivation" is not needed at all:
        // the addresses are said to come from the backup code.
        assert!(PAGE.contains("All your addresses come from your backup code"));
        assert!(!PAGE.contains("<strong>derivation</strong>"));
    }

    /// The log of blocks found says which block, when, and how much.
    ///
    /// That is what a miner comes to look at: not an abstract counter, their
    /// own blocks, with each one's gain and a link to the explorer.
    #[test]
    fn the_log_of_blocks_found_is_complete_and_escaped() {
        let s = script();
        assert!(s.contains("function paintFinds"), "no log");
        // Every field coming from the node goes through `esc` — the height
        // included, since it also enters an href attribute.
        for e in [
            "esc(String(t.height))",
            "esc(shortWhen(t.timestamp))",
            "esc(t.reward.q21)",
        ] {
            assert!(s.contains(e), "field not escaped: {e}");
        }
        // The height leads to the explorer of the same node, never elsewhere.
        assert!(s.contains(r#"href="/#/block/"#), "no link to the explorer");
        assert!(s.contains(r#"rel="noopener""#));
        // The total earned is shown, and comes from the node — not from a JS
        // addition.
        assert!(
            s.contains("state.earned"),
            "the earnings are not the node's"
        );
        // The empty state explains the lottery instead of showing a bare list.
        assert!(s.contains("It is a lottery"));
    }

    /// The balance's quick actions lead to the three main actions.
    #[test]
    fn the_balance_carries_the_quick_actions() {
        for v in ["receive", "send", "mine"] {
            assert!(
                PAGE.contains(&format!(r#"data-go="{v}""#)),
                "quick action missing: {v}"
            );
        }
        assert!(script().contains(r#"button[data-go]"#));
    }

    /// The activity reads at a glance: an icon per direction, a signed amount.
    #[test]
    fn the_activity_carries_icons_and_signs() {
        let s = script();
        assert!(s.contains("function kindIcon"), "no movement icons");
        // Three directions, three drawings — and an unknown kind falls back on
        // a generic drawing rather than on nothing.
        for cl in ["dir mine", "dir out", "dir in"] {
            assert!(s.contains(cl), "missing direction: {cl}");
        }
        // The amount received is shown signed and colored; absence stays a
        // dash.
        assert!(s.contains(r#""+ " + m.received.q21"#));
        assert!(PAGE.contains("td.plus{color:var(--accent)"));
        assert!(PAGE.contains("td.minus{color:var(--danger)"));
    }

    /// The security card promises restoration everywhere, and tells the code
    /// apart from the passphrase.
    ///
    /// Confusing the two is the first cause of funds believed lost: someone
    /// remembers their passphrase, loses their code, and discovers too late
    /// that the passphrase rebuilds nothing.
    #[test]
    fn the_security_card_says_what_saves_and_what_does_not() {
        assert!(PAGE.contains("The backup code is your wallet"));
        for os in ["Windows", "Mac", "Linux", "Raspberry Pi"] {
            assert!(PAGE.contains(os), "system missing from the promise: {os}");
        }
        assert!(PAGE.contains("which only protects the wallet on this"));
        assert!(PAGE.contains("Never take a photo of this code"));
    }

    /// No call to `tile` carries markup without going through `raw`.
    ///
    /// # The defect this test locks out
    ///
    /// A transaction's "Status" tile received its string as is:
    ///
    /// ```text
    ///     tile("Status", r.confirmed ? '<span class="badge">confirmed</span>' : ...)
    /// ```
    ///
    /// `tile` escapes by default — that is the right direction, the one that
    /// protects against injection — and so the page displayed its own markup
    /// in plain text, on screen. The first user to open a transaction saw it.
    ///
    /// No test could catch it: the existing ones looked for the opposite
    /// defect, markup inserted **without** escaping. One had to look the other
    /// way.
    ///
    /// The fix is not to add `raw` at that spot, but to provide a function —
    /// `badge` — that builds the label and takes care of the marking. This
    /// test checks that we do not go back.
    #[test]
    fn no_tile_carries_unmarked_markup() {
        let s = script();
        let mut rest = s;
        let mut examined = 0;
        while let Some(i) = rest.find("tile(") {
            rest = &rest[i + "tile(".len()..];
            // Balanced closing parenthesis: the arguments themselves contain
            // function calls.
            let mut depth = 1usize;
            let mut end = rest.len();
            for (j, c) in rest.char_indices() {
                match c {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            end = j;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let args = &rest[..end];
            examined += 1;

            // Markup is a chevron followed by a letter or a slash. A
            // comparison — `a.length < b` — carries a space, and must not be
            // mistaken for a tag.
            let bytes = args.as_bytes();
            let markup = bytes
                .windows(2)
                .any(|f| f[0] == b'<' && (f[1].is_ascii_alphabetic() || f[1] == b'/'));
            assert!(
                !markup || args.contains("raw("),
                "a tile carries markup without marking it: it will be escaped \
                 and displayed as plain text on screen.\n\n    tile({})\n\n\
                 Use badge(), or wrap the value in raw().",
                args.trim()
            );
        }
        assert!(
            examined >= 10,
            "the scan only found {examined} tiles: the page changed shape and \
             the test no longer checks anything"
        );
    }

    /// The page is usable on a phone before anywhere else.
    #[test]
    fn the_page_is_designed_for_the_phone_first() {
        assert!(PAGE.contains(r#"name="viewport""#));
        assert!(PAGE.contains("width=device-width, initial-scale=1"));
        // The widenings are `min-width`: the narrow layout is the one that
        // applies unconditionally.
        assert!(PAGE.contains("@media(min-width:560px)"));
        assert!(
            !PAGE.contains("@media(max-width"),
            "a max-width rule betrays a layout designed for the wide screen"
        );
    }

    /// The wallet reads in English, French and Japanese, and the choice takes
    /// one click.
    ///
    /// Translation works by matching the source text rather than through
    /// identifiers scattered in the page: that is what makes it possible to
    /// cover the text the script builds at run time too. This test locks in
    /// the mechanism and a few witness translations — losing them would
    /// otherwise go unnoticed until a user landed on a half-translated page.
    #[test]
    fn the_wallet_translates_into_three_languages() {
        // The selector, and its three flags.
        assert!(
            PAGE.contains(r#"id="languages""#),
            "language selector missing"
        );
        for l in ["en", "fr", "ja"] {
            assert!(
                PAGE.contains(&format!(r#"data-lang="{l}""#)),
                "language missing from the selector: {l}"
            );
        }

        let s = script();
        // The engine.
        for f in [
            "function q21Norm",
            "function q21Translate",
            "function q21TranslateText",
            "function q21ApplyLanguage",
            "MutationObserver",
        ] {
            assert!(s.contains(f), "translation engine incomplete: {f}");
        }

        // English is the source and the default: nothing remembered means
        // English, whatever the browser's own language.
        assert!(PAGE.contains(r#"<html lang="en">"#));
        assert!(s.contains(r#"let LANG = "en";"#));
        assert!(s.contains(r#"LANG = (code === "fr" || code === "ja") ? code : "en";"#));
        assert!(
            !s.contains("navigator.language"),
            "the default language must not follow the browser"
        );

        // A few witness translations, in both languages.
        let fr = table("I18N", "fr");
        let ja = table("I18N", "ja");
        for (en, fr_word, ja_word) in [
            ("Balance", "Solde", "残高"),
            ("Send", "Envoyer", "送る"),
            ("Network", "Réseau", "ネットワーク"),
        ] {
            assert_eq!(
                fr.get(en).map(String::as_str),
                Some(fr_word),
                "French lost: {en}"
            );
            assert_eq!(
                ja.get(en).map(String::as_str),
                Some(ja_word),
                "Japanese lost: {en}"
            );
        }

        // What is not translated must stay in English, never empty.
        assert!(
            s.contains("if (t !== null) v = t;"),
            "the fallback on the original text is gone"
        );

        // --- The three matching layers.
        //
        // Exact matching is not enough: a sentence built around a number
        // changes with every display, and would therefore never be
        // translated. The patterns capture the variable part; the prefixes
        // handle messages with a variable tail. Losing a layer would leave part
        // of the interface untranslated without any test failing.
        for layer in [
            "const I18N =",
            "const I18N_PATTERNS =",
            "const I18N_PREFIXES =",
        ] {
            assert!(s.contains(layer), "translation layer missing: {layer}");
        }
        assert!(
            s.contains("pattern.test(n)"),
            "the patterns are no longer applied"
        );

        // Dates and numbers follow the language: translating the words while
        // leaving "08/12/2025" to a Japanese reader would be a job half done.
        assert!(s.contains("function q21Locale"), "the locale is gone");
        for tag in ["en-US", "ja-JP", "fr-FR"] {
            assert!(s.contains(tag), "missing locale: {tag}");
        }
        assert!(
            !s.contains("toLocaleDateString(\"fr-FR\")"),
            "a date stays frozen in French"
        );
    }

    /// Every key of the translation tables is a text the page really writes.
    ///
    /// The tables are keyed by the English source. A key that no longer
    /// matches any text of the page is a translation that silently stopped
    /// working: the English changed, the table did not.
    #[test]
    fn every_table_key_appears_in_the_page() {
        let page = normalized_page();
        assert!(
            !page.contains("const I18N"),
            "the tables must not be searched"
        );
        let fr = table("I18N", "fr");
        assert!(
            fr.len() > 200,
            "only {} keys: the table is missing",
            fr.len()
        );
        // A key may also be a message the page builds from one of its prefixes
        // and another of its texts: "Could not reach the node: " followed by
        // the error the page itself raises.
        let prefixes = table("I18N_PREFIXES", "fr");
        let written = |k: &str| {
            page.contains(k)
                || crate::rpc::HISTORY_NOTES.contains(&k)
                || crate::rpc::SYNC_NOTES.contains(&k)
                || prefixes
                    .keys()
                    .any(|p| k.starts_with(p.as_str()) && page.contains(&k[p.len()..]))
        };
        let missing: Vec<&String> = fr.keys().filter(|k| !written(k)).collect();
        assert!(
            missing.is_empty(),
            "table keys not found in the page source: {missing:#?}"
        );
        // The two languages must cover exactly the same keys. Checking only
        // one direction let a string added to French but not Japanese (or the
        // reverse) fall back to English for half the users with no test
        // failing (campaign 11, human factor).
        let ja = table("I18N", "ja");
        for key in ja.keys() {
            assert!(
                fr.contains_key(key),
                "{key:?} is translated into Japanese only"
            );
        }
        for key in fr.keys() {
            assert!(
                ja.contains_key(key),
                "{key:?} is translated into French only: Japanese would fall back to English"
            );
        }
        for lang in ["fr", "ja"] {
            for key in table("I18N_PREFIXES", lang).keys() {
                assert!(
                    page.contains(key.trim_end()),
                    "prefix not found in the page source: {key:?}"
                );
            }
        }
    }

    /// Selecting French gives back, word for word, the French the page was
    /// written in before English became the source — checked here for the
    /// messages that matter for the safety of the funds: the connection badge,
    /// the backup code warnings, and the help shown when the node has no
    /// server address.
    #[test]
    fn the_french_table_gives_back_the_original_french() {
        let fr = table("I18N", "fr");
        // The wording is compared; where today's page used a no-break space
        // (French typography before ":" or after a closing tag), so does the
        // table, and the browser comparison checks those to the character.
        let french = |en: &str| -> String {
            fr.get(en)
                .unwrap_or_else(|| panic!("no French for {en:?}"))
                .replace('\u{a0}', " ")
                .trim()
                .to_string()
        };
        for (en, original) in [
            // The connection badge.
            ("Connected", "Connecté"),
            ("Syncing", "Synchronisation"),
            ("Offline", "Hors connexion"),
            ("· no computer reachable", "· aucun ordinateur joignable"),
            // The backup code warnings.
            ("The backup code is your wallet", "Le code de sauvegarde est votre portefeuille"),
            (
                "The file on this disk is only a working copy.",
                "Le fichier sur ce disque n'est qu'une copie de travail.",
            ),
            // Since 0.5.6, in plain words (validated wording).
            (
                "With this code, you get your whole wallet back — addresses and funds — on any computer: Windows, Mac, Linux or Raspberry Pi. Just choose “I already have a backup code”.",
                "Avec ce code, vous retrouvez tout votre portefeuille, adresses et fonds, sur n'importe quel ordinateur : Windows, Mac, Linux ou Raspberry Pi. Choisissez simplement « I already have a backup code » (J'ai déjà un code de sauvegarde).",
            ),
            ("Two things you must never do", "Deux choses à ne jamais faire"),
            (
                "Never take a photo of this code and never save it online: anyone who reads it can take your funds. Do not confuse it with your",
                "Ne prenez jamais ce code en photo et ne l'enregistrez pas en ligne : quiconque le lit peut prendre vos fonds. Ne le confondez pas avec votre",
            ),
            ("passphrase", "phrase secrète"),
            (
                ", which only protects the wallet on this computer.",
                ", qui protège seulement le portefeuille sur cet ordinateur.",
            ),
            // The help for a node without a server address.
            (
                "No bootstrap address: this node is not looking for anyone",
                "Aucune adresse de départ : ce nœud ne cherche personne",
            ),
            (
                "The program contains no server address, and that is deliberate: an address hard-coded into distributed software would become a permanent dependency on whoever controls it. It is provided separately, in a file you can edit. Create q21-data/bootstrap.txt next to the program, add the line bootstrap.q21.dev:21121 to it, then restart. JOIN.md, which ships with the program, explains this step and how to add more entry points.",
                "Le programme ne contient l'adresse d'aucun serveur, et c'est voulu : une adresse gravée dans un logiciel distribué deviendrait une dépendance permanente envers celui qui la tient. Elle se donne à côté, dans un fichier que vous pouvez modifier. Créez q21-data/bootstrap.txt auprès du programme, écrivez-y la ligne bootstrap.q21.dev:21121, puis relancez. JOIN.md, livré avec le programme, détaille ce geste et la façon d'ajouter d'autres points d'entrée.",
            ),
        ] {
            assert_eq!(french(en), original, "the French for {en:?} changed");
        }
    }

    /// English is the source: outside the translation tables, the page has no
    /// French left.
    #[test]
    fn english_is_the_source_language() {
        let rest = page_without_tables().replace(r#"title="Français""#, "");
        for c in rest.chars() {
            assert!(
                !"àâäçéèêëîïôöùûüÿœæÀÂÇÉÈÊÎÔÙÛŒ«»".contains(c),
                "French character {c:?} outside the translation tables"
            );
        }
        assert!(!rest.contains(" nœud"), "French left in the page");
    }

    /// The explorer reads this page's token under its key: renaming one
    /// without the other brings back the token panel of 0.4.1. And the link
    /// carries no token: the explorer would take it for a launch token.
    #[test]
    fn the_explorer_link_relies_on_the_shared_origin() {
        assert!(PAGE.contains(r#"const SESSION_KEY = "q21-token";"#));
        assert!(crate::explorer::PAGE.contains(r#"const WALLET_KEY = "q21-token";"#));
        assert!(PAGE.contains(r#"<a class="flat" id="explorer-link" href="/">"#));
        assert!(!PAGE.contains("linkExplorer"));
    }

    /// "Give me your wallet address" has an answer on arrival: the Receive
    /// screen shows one address, whole, with a copy button and a link to the
    /// explorer - escaped on all three paths.
    #[test]
    fn the_receive_screen_shows_the_address_to_give() {
        assert!(PAGE.contains(r#"<div id="my-address">"#));
        assert!(PAGE.contains("<h3>Which address should I give?</h3>"));
        let s = script();
        let d = s
            .find("async function renderMyAddress(")
            .expect("the function");
        let f = s[d..].find("\n}").expect("its end") + d;
        let body = &s[d..f];
        assert_eq!(body.matches("esc(a)").count(), 3);
        assert!(
            body.contains("isShown(x) && !x.consumed"),
            "never a used key"
        );
        assert!(
            body.contains("myAddressAsked = true"),
            "one request at most"
        );
        assert!(script().contains("renderBook();\n    renderMyAddress();"));
    }

    /// The Activity tab can go further back than its first hundred rows,
    /// and the filter travels with the request.
    #[test]
    fn the_activity_can_show_older_movements() {
        assert!(PAGE.contains(r#"id="activity-more-button""#));
        let s = script();
        assert!(s.contains("const ACTIVITY_MAX = 2000;"));
        assert!(s.contains(r#"call("listtransactions", activityQuery())"#));
        assert!(
            s.contains("activityLimit = ACTIVITY_STEP;"),
            "a new filter starts again at a hundred"
        );
        // Only the four known kinds can leave the page.
        assert!(s.contains(r#"["send", "receive", "mining"].includes(activityFilter)"#));
    }

    /// The notes the node attaches to a history are translated: the Activity
    /// tab showed them in English to every reader until 0.4.3.
    #[test]
    fn every_history_note_is_translated() {
        let fr = table("I18N", "fr");
        let ja = table("I18N", "ja");
        for note in crate::rpc::HISTORY_NOTES {
            assert!(fr.contains_key(note), "no French for: {note}");
            assert!(ja.contains_key(note), "no Japanese for: {note}");
        }
    }

    /// A node still starting (code -32006) is shown with its phase, in the
    /// three languages, never as a node that does not answer.
    #[test]
    fn a_starting_node_shows_its_phase() {
        let s = script();
        assert!(s.contains("if (j.error.code === -32006){"));
        assert!(s.contains("e.starting = true;"));
        assert!(s.contains(
            "showError(e.starting ? e.message : \"Could not reach the node: \" + e.message);"
        ));
        // The phases the node names, as `starting_answer` writes them.
        for phase in ["checking the last blocks", "restoring pending transactions"] {
            assert!(s.contains(&format!("phase === \"{phase}\"")), "{phase}");
        }
        let fr = table("I18N", "fr");
        let ja = table("I18N", "ja");
        assert_eq!(fr.get("Starting…").map(String::as_str), Some("Démarrage…"));
        assert_eq!(ja.get("Starting…").map(String::as_str), Some("起動中…"));
        for (en, fr_t, ja_t) in [
            (
                r"/^Starting: checking the last blocks \((.+) of (.+)\)…$/",
                "\"Démarrage : vérification des derniers blocs ($1 sur $2)…\"",
                "\"起動中：最近のブロックを確認しています（$1 / $2）…\"",
            ),
            (
                r"/^Starting: restoring pending transactions \((.+) of (.+)\)…$/",
                "\"Démarrage : reprise des transactions en attente ($1 sur $2)…\"",
                "\"起動中：保留中の取引を復元しています（$1 / $2）…\"",
            ),
        ] {
            assert!(s.contains(&format!("[{en}, {fr_t}]")), "French: {en}");
            assert!(s.contains(&format!("[{en}, {ja_t}]")), "Japanese: {en}");
        }
    }

    /// So are the notes of the sync status, under the banner: "No peer
    /// connected" stayed in English on a French screen until 0.5.0.
    #[test]
    fn every_sync_note_is_translated() {
        let fr = table("I18N", "fr");
        let ja = table("I18N", "ja");
        for note in crate::rpc::SYNC_NOTES {
            assert!(fr.contains_key(note), "no French for: {note}");
            assert!(ja.contains_key(note), "no Japanese for: {note}");
        }
    }

    /// The script of the Channels tab, from its heading to the end.
    fn channel_script() -> &'static str {
        let s = script();
        let start = s
            .find("// Payment channels\n// ---")
            .expect("the channels section of the script");
        &s[start..]
    }

    /// The body of a function of the channels script, up to its closing
    /// brace at the start of a line.
    fn channel_function(head: &str) -> &'static str {
        let s = channel_script();
        let d = s.find(head).unwrap_or_else(|| panic!("no {head}"));
        let f = s[d..].find("\n}").expect("its end") + d;
        &s[d..f]
    }

    /// The text nodes of a markup fragment, as the translation engine sees
    /// them: what lies between tags, its white space collapsed, its
    /// interpolations taken out.
    fn text_nodes(markup: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut rest = markup;
        while let Some(close) = rest.find('>') {
            rest = &rest[close + 1..];
            let end = rest.find('<').unwrap_or(rest.len());
            let mut text = rest[..end].to_string();
            // `${...}` is a value, not a text of the page.
            while let Some(i) = text.find("${") {
                let j = text[i..].find('}').map_or(text.len(), |j| i + j + 1);
                text.replace_range(i..j, "\u{1}");
            }
            for piece in text.split('\u{1}') {
                let t = piece
                    .replace("&nbsp;", " ")
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
                // A unit after a figure ("Q21") is not a text to translate.
                if t.chars().any(|c| c.is_ascii_lowercase()) {
                    out.push(t);
                }
            }
            rest = &rest[end..];
        }
        out
    }

    /// Every text of the Channels tab reads in French and in Japanese.
    ///
    /// The tab is checked whole: its markup, the markup its script writes,
    /// the sentences it writes whole, and the ones it builds around a figure,
    /// which go through a pattern of both languages. A sentence added in
    /// English alone fails here, not in front of a reader.
    #[test]
    fn every_channel_text_is_translated() {
        let fr = table("I18N", "fr");
        let ja = table("I18N", "ja");
        let both = |t: &str| fr.contains_key(t) && ja.contains_key(t);

        let start = PAGE
            .find(r#"<section class="view" id="view-channels""#)
            .expect("the channels view");
        let end = start + PAGE[start..].find("</section>").expect("its end");
        let mut texts = text_nodes(&PAGE[start..end]);
        texts.push("Channels".to_string());

        // The markup the script writes, and its whole sentences.
        let s = channel_script();
        let mut i = 0;
        while let Some(a) = s[i..].find('`') {
            let a = i + a + 1;
            let b = a + s[a..].find('`').expect("closed template");
            texts.extend(text_nodes(&s[a..b]));
            i = b + 1;
        }
        let mut fragments = Vec::new();
        let mut i = 0;
        while let Some(a) = s[i..].find('"') {
            let a = i + a + 1;
            let b = a + s[a..].find('"').expect("closed string");
            let lit = &s[a..b];
            i = b + 1;
            let starts = lit
                .chars()
                .next()
                .is_some_and(|c| c.is_uppercase() || c == '✓');
            if !starts || lit.contains('#') || lit.contains("view-") {
                continue;
            }
            if lit.ends_with(' ') {
                fragments.push(lit.to_string());
            } else {
                texts.push(lit.to_string());
            }
        }
        // The words of the channel states.
        let phases = channel_function("const CHANNEL_PHASES = {");
        for line in phases.lines().skip(1) {
            if let Some((_, v)) = line.split_once(": \"") {
                texts.push(v.trim_end_matches(',').trim_end_matches('"').to_string());
            }
        }
        let missing: Vec<&String> = texts.iter().filter(|t| !both(t)).collect();
        assert!(
            missing.is_empty(),
            "channel texts without French or Japanese: {missing:#?}"
        );
        assert!(texts.len() > 80, "only {} texts found", texts.len());

        // A sentence built around a figure starts with a fragment: it must
        // open a prefix or a pattern of both languages.
        let prefixes_fr = table("I18N_PREFIXES", "fr");
        let prefixes_ja = table("I18N_PREFIXES", "ja");
        let patterns = {
            let page = script();
            let a = page.find("const I18N_PATTERNS = {").expect("patterns");
            let b = a + page[a..].find("\n};").expect("their end");
            &page[a..b]
        };
        let ja_at = patterns.find("\"ja\": [").expect("Japanese patterns");
        let (pat_fr, pat_ja) = patterns.split_at(ja_at);
        let opens = |block: &str, fragment: &str| {
            block
                .lines()
                .filter_map(|l| l.trim().strip_prefix("[/^"))
                .any(|p| p.replace('\\', "").starts_with(fragment))
        };
        for f in &fragments {
            let prefixed = prefixes_fr.contains_key(f) && prefixes_ja.contains_key(f);
            assert!(
                prefixed || (opens(pat_fr, f) && opens(pat_ja, f)),
                "a sentence starting with {f:?} has no pattern in both languages"
            );
        }
        assert!(fragments.len() >= 10, "only {} fragments", fragments.len());
        // And the counts that end a sentence.
        for tail in [
            r"/^(.+) block\(s\) remain, about (.+) days\.$/",
            r"/^(.+) block\(s\) remain, about (.+)\.$/",
        ] {
            assert_eq!(patterns.matches(tail).count(), 2, "{tail}");
        }
    }

    /// A channel is offered only with a peer whose channel session is up, and
    /// the peer is named by the node id that session authenticated — never by
    /// an id the peer announces of itself, nor by an address.
    #[test]
    fn channel_peers_are_those_with_a_session_named_by_its_node_id() {
        let s = channel_script();
        assert!(
            !s.contains("p.channel_id"),
            "an announced id is still shown"
        );
        let key = channel_function("function channelPeerKey(");
        assert!(key.contains("p.channel_session"));
        assert!(!key.contains("p.address"));
        let listed = channel_function("function channelSessionPeer(");
        assert!(listed.contains("CHANNEL_ID.test(channelPeerKey(p))"));
        // A link with a session but no capability flag — one opened before
        // the activation — is listed too.
        assert!(
            !listed.contains("supports_channels"),
            "the session alone counts"
        );
        // A channel opens only toward the peer whose session proved to be
        // the contact chosen: never a peer picked by its place in a list.
        let peer = channel_function("function contactPeer(");
        assert!(peer.contains("channelSessionPeer(p)"));
        assert!(peer.contains("String(p.channel_owner) === String(c.owner)"));
        let open = &s[s
            .find(r#"getElementById("channel-open-form").addEventListener"#)
            .unwrap()..];
        let open = &open[..open.find("\n});").unwrap()];
        assert!(open.contains("const p = c ? contactPeer(c) : null;"));
        assert!(open.contains("const peer = channelPeerKey(p);"));
        assert!(
            !s.contains("channel-peer-field"),
            "no list of peers to open with"
        );
        // And it is sent only to the contact still chosen.
        assert!(s.contains("if (preparedOpen.owner !== selectedOwner){ showOpenForm(); return; }"));
    }

    /// What comes from the node is escaped on its way into the tab: peer
    /// addresses and ids, channel ids — in the text and in the attributes —
    /// amounts, states and error messages.
    #[test]
    fn channel_values_are_escaped() {
        let s = channel_script();
        // All the markup is in template literals, whose interpolations the
        // test above checks one by one; no markup is concatenated by hand.
        assert!(!s.contains("'<"), "markup assembled outside a template");
        assert!(!s.contains("\"<"), "markup assembled outside a template");

        // The rows, and who each link is with.
        let rows = channel_function("function paintChannels(").to_owned()
            + channel_function("function channelWho(");
        for e in [
            "esc(peerPlace(String(p.address), p.outbound))",
            "esc(c.label)",
            "trunc(p.channel_session, 8)",
            r#"data-pay="${esc(cid)}""#,
            r#"data-close="${esc(cid)}""#,
            "esc(q21FromUnits(channelUsable(ch)))",
            "esc(q21FromUnits(send > 0n ? send : 0n))",
            "esc(q21FromUnits(channelReceivable(ch)))",
            "q21FromUnits(arriving)",
        ] {
            assert!(rows.contains(e), "the channel table does not escape: {e}");
        }
        // An unknown state from the node is shown, escaped, rather than
        // dropped.
        assert!(channel_function("function channelState(").contains("${esc(word)}"));
        let row = channel_function("function contactRow(");
        assert!(row.contains(r#"data-select="${esc(o)}""#));
        assert!(row.contains(r#"<b translate="no">${esc(c.label)}</b>"#));
        let archive = channel_function("function paintArchive(");
        assert!(archive.contains(r#"<span translate="no">${esc(c.label)}</span>"#));
        assert!(archive.contains("trunc(String(a.channel_id), 8)"));
        assert!(archive.contains("channelUnits(a.final_local)"));
        assert!(
            archive.contains("closeReserve()"),
            "archives without the reserve"
        );
        let refusal = channel_function("function channelRefusal(");
        assert!(refusal.contains("esc(plain || m)"));
        assert!(refusal.contains(r#"esc("Technical detail: " + m)"#));

        // A channel id read back from the page is checked before it is sent.
        for f in [
            "function paintPayForm(",
            "async function reviewPayment(",
            "function paintCloseDialog(",
            "function paintForceDialog(",
            "async function loadHistory(",
        ] {
            assert!(
                channel_function(f).contains("CHANNEL_ID.test(cid)")
                    || channel_function(f).contains("CHANNEL_ID.test(String(ch.channel_id))"),
                "{f} uses a channel id without checking it"
            );
        }
        assert!(s.contains("const CHANNEL_ID = /^[0-9a-f]{64}$/;"));
        // Amounts: integers of units, through BigInt, out as digits.
        assert!(channel_function("function channelUnits(").contains("unitsOf(v)"));
        assert!(s.contains(r#"',"amount":' + p.amount.toString() + '}'"#));
        assert!(s.contains(r#"',"capacity":' + p.capacity.toString() + maxFeeField() + '}'"#));
        assert!(s.contains(r#"',"amount":' + p.amount.toString() + maxFeeField() + '}'"#));
        // The most fee, as digits too.
        assert!(channel_function("function maxFeeField(").contains("most.toString()"));
    }

    /// Opening, paying and closing each go through a confirmation that says
    /// what moves, and the call that moves funds is only reachable from it.
    #[test]
    fn every_channel_action_goes_through_a_confirmation() {
        let s = channel_script();
        // Opening: the call leaves only from the button of the confirmation,
        // which states what gets locked, the fee, and that the funds stay
        // recoverable.
        assert_eq!(s.matches(r#"call("channelopen""#).count(), 1);
        let open = s
            .find(r#"document.getElementById("channel-open-button").addEventListener"#)
            .expect("the confirmation button");
        let call = s.find(r#"call("channelopen""#).expect("the call");
        assert!(
            call > open && call - open < 600,
            "channelopen outside its confirmation"
        );
        assert!(channel_function("function showOpenForm(").contains("preparedOpen = null"));
        let confirmation = PAGE
            .find(r#"<div id="channel-open-confirmation" hidden>"#)
            .expect("the open confirmation");
        let end = confirmation
            + PAGE[confirmation..]
                .find("</div>\n\n        <div id=\"channel-action\"")
                .expect("its end");
        let block = &PAGE[confirmation..end];
        for e in [
            "Funds set aside for this channel",
            r#"id="channel-open-delay""#,
            r#"id="channel-open-recap""#,
            r#"id="channel-open-cancel""#,
            r#"id="channel-open-button""#,
        ] {
            assert!(block.contains(e), "the open confirmation lacks {e}");
        }
        for e in [
            "Locked in the channel",
            "Funding fee, on the chain",
            "Total debited",
        ] {
            assert!(s.contains(e), "the open recap lacks {e}");
        }
        assert!(
            channel_function("function channelDelayText(").contains("your funds stay recoverable")
        );

        // Paying and closing: one function sends them, only from the
        // confirmation's button, and only what was prepared.
        let confirm = channel_function("async function confirmChannel(");
        assert!(confirm.contains("const p = preparedChannel;\n  if (!p || channelBusy) return;"));
        for m in ["channelpay", "channelclose"] {
            let call = format!(r#"call("{m}""#);
            assert_eq!(s.matches(&call).count(), 1, "{m} called more than once");
            assert!(confirm.contains(&call), "{m} sent outside the confirmation");
        }
        assert_eq!(
            s.matches("confirmChannel(").count(),
            2,
            "one definition, one caller"
        );
        assert!(
            s.contains(r#"if (b.matches("[data-channel-confirm]")){ confirmChannel(b); return; }"#)
        );
        for (f, warning) in [
            (
                "async function reviewPayment(",
                "A channel payment is final",
            ),
            ("function paintCloseDialog(", "Closing ends the channel"),
            (
                "function paintForceDialog(",
                "Use this only if the peer is gone",
            ),
        ] {
            let body = channel_function(f);
            assert!(body.contains(warning), "{f}: no warning");
            assert!(
                body.contains("data-channel-confirm"),
                "{f}: no confirm button"
            );
            assert!(body.contains("data-channel-back"), "{f}: no way back");
            assert!(
                body.contains("preparedChannel = {kind:"),
                "{f}: nothing prepared"
            );
        }
        // The close states its fee and the delay of a close without the peer.
        let close = channel_function("function paintCloseDialog(");
        assert!(close.contains("channelTerms.close_fee.q21"));
        assert!(close.contains("channelDelayText(ch)"));
        // A close without the other side shows the high fee it pays, from the
        // node, when this side pays it.
        let recap = channel_function("function closeRecap(");
        assert!(recap.contains("channelUnits(ch.force_close_fee)"));
        assert!(recap.contains("ch.we_funded === true"));
        assert!(channel_function("function paintForceDialog(").contains("closeRecap(ch, true)"));
        // A copy older than the channel offers nothing that moves funds.
        for f in ["function paintCloseDialog(", "function paintForceDialog("] {
            assert!(
                channel_function(f).contains("if (ch.behind){ channelAction(\"\"); return; }"),
                "{f}"
            );
        }
        assert!(channel_function("async function reviewPayment(")
            .contains("if (ch.behind) return refuse("));
        // The two answers of a payment are told apart.
        assert!(confirm.contains(r#"String(r.status) === "settled""#));
        assert!(confirm.contains("Payment pending"));
    }

    /// The tab says when channels activate, and offers nothing before.
    #[test]
    fn the_channels_tab_waits_for_their_activation() {
        let s = channel_script();
        let status = channel_function("function paintChannelStatus(");
        assert!(status.contains("st.active === true"));
        assert!(status.contains("body.hidden = true;"));
        // No height is announced while none is scheduled (null, on mainnet).
        assert!(status.contains("Number.isSafeInteger(h)"));
        assert!(status.contains("st.activation_height != null"));
        assert!(status.contains("Channels activate at block "));
        assert!(status.contains(" block(s) remain, "));
        assert!(status.contains("aboutSeconds(st.eta_seconds)"));
        // The status comes first, and nothing else is asked before it says
        // channels are active.
        let load = channel_function("async function loadChannels(");
        let first = load.find(r#"call("channelstatus")"#).expect("status read");
        let list = load.find(r#"call("channellist")"#).expect("list read");
        assert!(first < list);
        assert!(load.contains(r#"if (!paintChannelStatus(await call("channelstatus"))) return;"#));
        // The open form lives in the zone that stays hidden until then.
        let zone = PAGE
            .find(r#"<div id="channel-zone" hidden>"#)
            .expect("zone");
        let form = PAGE.find(r#"<form id="channel-open-form""#).expect("form");
        let note = PAGE
            .find("What is a private channel?")
            .expect("explanation");
        assert!(zone < form && form < note);
        assert!(s.contains("Payment channels are not active yet"));
    }

    /// The five refusals a user meets are told in plain words.
    #[test]
    fn channel_errors_are_explained() {
        let problem = channel_function("function channelProblem(");
        for (node, plain) in [
            (
                "/not connected|disconnected",
                "The other side is not reachable right now",
            ),
            ("/shutting down/", "The wallet is shutting down"),
            (
                "/already in flight/",
                "A payment is already in flight in this channel.",
            ),
            (
                "/insufficient channel balance/",
                "Your balance in this channel is too low",
            ),
            ("/insufficient/", "Your available balance is too low"),
            (
                "/cannot pay the closing fee/",
                "Your share of this channel is too small to pay the closing fee.",
            ),
            (
                "/regtest only|not active/",
                "Payment channels are not active on this network yet.",
            ),
        ] {
            assert!(problem.contains(node), "not recognized: {node}");
            assert!(problem.contains(plain), "not explained: {plain}");
        }
        // A payment the peer did not hear the end of is pending, not lost.
        let confirm = channel_function("async function confirmChannel(");
        assert!(confirm.contains("completes when the channel reconnects"));
        // And a close refused for an absent peer offers the way out.
        assert!(confirm.contains("forceOffer(p.cid, "));
    }

    /// A close reads as done, funds returned, once its transaction is as
    /// deep as a funding: not after the 721 blocks the node keeps watching.
    #[test]
    fn a_close_reads_done_once_its_funds_are_back() {
        let done = channel_function("function closeDone(");
        assert!(done.contains("ch.close_height"));
        assert!(done.contains("ch.funding_depth"));
        assert!(done.contains("tip - at + 1 >= depth"));
        assert!(done.contains("Number.isSafeInteger(at)"));
        let state = channel_function("function channelState(");
        assert!(state.contains("closed · funds returned"));
        let rows = channel_function("function paintChannels(");
        assert!(rows.contains(r#"(phase === "closing" && !closeDone(ch))"#));
    }

    /// The people behind the peers: a contact is named, never translated,
    /// and anything that moves funds toward a peer that is not a verified
    /// contact waits for a tick.
    #[test]
    fn an_unverified_peer_asks_for_a_tick() {
        let s = channel_script();
        // The open: hidden for a verified contact, the button off until the
        // tick otherwise, and the handler checks it again.
        assert!(PAGE.contains(r#"<div class="warn" id="channel-open-unverified" hidden>"#));
        assert!(s.contains(r#"document.getElementById("channel-open-button").disabled = !sure;"#));
        assert!(s.contains(
            r#"if (!preparedOpen.sure && !document.getElementById("channel-open-assume").checked) return;"#
        ));
        // The payment: the same, in its confirmation.
        let pay = channel_function("async function reviewPayment(");
        assert!(pay.contains("const sure = channelPeerVerified(ch);"));
        assert!(pay.contains(r#"${html(sure ? "" : assumeBlock())}"#));
        assert!(pay.contains(r#"data-channel-confirm${html(sure ? "" : " disabled")}"#));
        let verified = channel_function("function channelPeerVerified(");
        assert!(verified.contains("c && c.verified"));
        // A contact's own name is left as it was typed.
        let engine = script();
        assert!(engine.contains(r#"if (box && box.closest('[translate="no"]')) return;"#));
        assert!(engine.contains(r#"if (n.getAttribute("translate") === "no") return;"#));
        assert!(channel_function("function channelPeerHtml(")
            .contains(r#"<span translate="no">${esc(c.label)}</span>"#));
        // The words read aloud too.
        assert!(s.contains(r#"<ol class="words" translate="no">"#));
    }

    /// A verification is confirmed by the holder, on either outcome, and a
    /// mismatch says not to pay.
    #[test]
    fn a_verification_is_concluded_by_the_holder() {
        let s = channel_script();
        assert_eq!(s.matches(r#"call("contactconfirm""#).count(), 1);
        assert!(s.contains(r#"',"matched":' + (yes ? "true" : "false")"#));
        assert!(s.contains("The words did not match"));
        assert!(s.contains("Do not pay this peer"));
        // Ids sent back to the node are checked first.
        assert!(s.contains(r#"if (!/^\d+$/.test(conn)) return;"#));
        assert!(s.contains("if (!OWNER_HEX.test(o)) return;"));
        // On any tab, and not while the page is hidden.
        assert!(s.contains("setInterval(pollVerifications, 3000);"));
        assert!(channel_function("async function pollVerifications(").contains("document.hidden"));
    }

    /// Registering a name says that its price is destroyed and what it
    /// costs in all — price, network fee, total, read from the node — before
    /// anything is sent; it sends only the name that was checked, and the fee
    /// shown is the most the node may take.
    #[test]
    fn a_name_is_registered_from_its_confirmation() {
        let s = channel_script();
        assert_eq!(s.matches(r#"call("nameregister""#).count(), 2);
        let preview = s
            .find(r#"call("nameregister", '{"name":' + JSON.stringify(String(c.name)) + ',"preview":true}')"#)
            .expect("the preview");
        let reg = s
            .find(r#"call("nameregister", '{"name":' + JSON.stringify(p.name) + ',"max_fee":' + p.fee.toString() + '}')"#)
            .expect("the registration, bounded by the fee shown");
        let confirm = s.find("button[data-name-confirm]").unwrap();
        assert!(preview < confirm && confirm < reg && reg - confirm < 700);
        assert!(s.contains("The price is destroyed"));
        assert!(s.contains("preparedName = {name: String(c.name), fee: unitsOf(p.fee)};"));
        for row in [
            "${esc(p.price.q21)} Q21",
            "${esc(p.fee.q21)} Q21",
            "${esc(p.total.q21)} Q21",
        ] {
            assert!(s.contains(row), "the confirmation lacks {row}");
        }
        // Bringing back what sits on the identity address: its fee first, then
        // the same bound.
        assert!(s.contains(r#"call("identitysweep", '{"preview":true}')"#));
        assert!(s.contains(r#"call("identitysweep", '{"max_fee":' + p.fee.toString() + '}')"#));
        // The names sit in three places on top of the tab; an empty one opens
        // the form.
        let names = channel_function("function paintIdentity(");
        assert!(names.contains("for (let i = names.length; i < most; i++)"));
        assert!(names.contains("+ Create my name"));
        assert!(names.contains("+ Another name"));
        assert!(names.contains(r#""My names · " + names.length + " of " + most"#));
        let top = PAGE.find(r#"<div class="card" id="names-card">"#).unwrap();
        let steps = PAGE
            .find(r#"<ol class="steps" id="channel-steps">"#)
            .unwrap();
        assert!(top < steps, "the names come first");
    }

    /// The channel data is read every few seconds, and only while the tab is
    /// in view.
    #[test]
    fn the_channels_tab_polls_only_while_visible() {
        let s = channel_script();
        assert!(s.contains(
            r#"if (!document.getElementById("view-channels").hidden && !document.hidden) loadChannels();
}, 5000);"#
        ));
        assert!(s.contains("if (channelLoading) return;"));
        assert!(script().contains(r#"if (name === "channels") loadChannels();"#));
        // The node's terms are constants: read once, not at every round.
        assert!(channel_function("async function loadChannels(").contains("if (!channelInfo){"));
    }

    /// A channel that is over leaves the panel for the archives: kept by
    /// the node for good, folded behind a chevron, sorted by month and year,
    /// with no action that could move funds.
    #[test]
    fn a_finished_link_goes_to_the_archive() {
        assert!(PAGE.contains(r#"<button type="button" id="archive-toggle" aria-expanded="false" aria-controls="archive-body">"#));
        assert!(PAGE.contains(r#"<div id="archive-body" hidden>"#));
        assert!(
            PAGE.contains(r#"#archive-toggle[aria-expanded="true"] svg{transform:rotate(90deg)}"#)
        );
        assert!(PAGE.contains(r#"<tbody id="channel-archive-rows"></tbody>"#));
        assert!(PAGE.contains(r#"<select id="archive-month"></select>"#));
        assert!(PAGE.contains(r#"<select id="archive-year"></select>"#));
        let s = channel_script();
        assert!(s.contains(r#"call("channelarchive")"#));
        // The node's archives, and the channels whose funds are back that the
        // node still watches: both are over.
        let entries = channel_function("function archiveEntries(");
        assert!(entries.contains(
            "channelList.filter(ch => channelDone(ch) && !ids.has(String(ch.channel_id)))"
        ));
        let paint = channel_function("function paintArchive(");
        assert!(paint.contains("d.getMonth() === Number(mv)"));
        assert!(paint.contains("d.getFullYear() === Number(yv)"));
        assert!(!paint.contains("data-pay"));
        assert!(!paint.contains("data-close"));
        // The panel shows a channel only while it is not over.
        let live = channel_function("function contactLink(");
        assert!(live.contains("!channelDone(ch)"));
        let rows = channel_function("function paintChannels(");
        assert!(rows.contains("const live = channelList.filter(ch => !channelDone(ch));"));
        // A penalty only broadcast still has funds at stake: it stays in the
        // panel until its close is buried, like any other close.
        let done = channel_function("function channelDone(");
        assert!(done.contains(r#"String(ch.phase) === "closed" || closeDone(ch)"#));
        assert!(!done.contains("penalised"));
        let state = channel_function("function channelState(");
        assert!(state.contains(r#"(phase === "penalised" && closeDone(ch))"#));
    }

    /// A verification is told apart by its words: one concluded and hidden
    /// does not hide the next one on the same connection.
    #[test]
    fn a_second_verification_shows_again() {
        let id = channel_function("function verifyId(");
        assert!(id.contains(r#"String(v.connection) + ":" + String(v.status) + ":" + words"#));
        let s = channel_script();
        assert!(s.contains("!verifyHidden.has(verifyId(v))"));
        assert!(s.contains(r#"data-verify-hide="${esc(verifyId(v))}""#));
        assert!(
            s.contains(r#"data-verify-yes="${esc(conn)}" data-verify-id="${esc(verifyId(v))}""#)
        );
        assert!(s.contains("verifyHidden.add(String(yes.dataset.verifyId));"));
        // Never the bare connection number, which outlives a verification.
        assert!(!s.contains("verifyHidden.add(conn)"));
        // The words stay in view wherever the page is scrolled, and can be
        // put aside for later without concluding anything.
        assert!(PAGE.contains("#verify-panel{position:fixed;"));
        assert!(PAGE.contains("bottom:calc(5.2rem + env(safe-area-inset-bottom))"));
        assert_eq!(
            s.matches(r#"data-verify-hide="${esc(verifyId(v))}">Later</button>"#)
                .count(),
            2
        );
    }

    /// Finding someone reads the chain first; only a name that was found
    /// is added, and never one's own.
    #[test]
    fn a_contact_is_found_by_name_before_it_is_added() {
        let s = channel_script();
        let find = &s[s
            .find(r#"getElementById("find-form").addEventListener"#)
            .unwrap()..];
        let find = &find[..find.find("\n});").unwrap()];
        assert!(find.contains(r#"call("namelookup""#));
        assert!(!find.contains("contactadd"));
        assert!(find.contains("if (r.registered !== true)"));
        assert!(find.contains("String(identity.identity_address) === String(r.owner_address)"));
        assert!(find.contains("if (contactOf(r.owner))"));
        assert!(find.contains("foundName = String(r.name);"));
        let add = &s[s
            .find(r#"getElementById("find-result").addEventListener"#)
            .unwrap()..];
        let add = &add[..add.find("\n});").unwrap()];
        assert!(add.contains("if (!b || !foundName) return;"));
        assert!(add.contains(r#"',"name":' + JSON.stringify(name)"#));
        assert!(add.contains("const name = foundName;"));
        // Each new lookup forgets the previous result, and a slower answer to
        // an earlier one is dropped.
        assert!(find.find("foundName = null;").unwrap() < find.find("namelookup").unwrap());
        assert!(find.contains("const seq = ++findSeq;"));
        assert!(find.contains("if (seq !== findSeq) return;"));
        assert!(!add.contains("insertAdjacentHTML"));
    }

    /// The panel offers one next step with the contact chosen, in the order
    /// that keeps funds safe: connect, check with words, then open, then pay.
    /// A channel is found by the identity address its peer proved, kept by
    /// the node, so that it stays with its contact while the peer is offline.
    #[test]
    fn a_contact_card_offers_the_next_safe_step() {
        let a = channel_function("function panelContactBody(");
        let connect = a.find("data-contact-connect=").unwrap();
        let verify = a.find("data-verify-start=").unwrap();
        let ready = a.find("if (!contactPeer(c))").unwrap();
        let open = a.find("Open a private channel").unwrap();
        assert!(connect < verify && verify < ready && ready < open);
        assert!(a.contains("if (!c.verified)"));
        let paint = channel_function("function paintPanel(");
        assert!(paint.contains(
            "const canOpen = !!(c && !ch && c.connected && c.verified && contactPeer(c));"
        ));
        assert!(paint.contains(
            r#"document.getElementById("channel-open-card").hidden = !canOpen || !!preparedOpen;"#
        ));
        let body = channel_function("function panelChannelBody(");
        assert!(body.find("if (ch.behind)").unwrap() < body.find("data-pay=").unwrap());
        assert!(channel_function("function contactLink(")
            .contains(r#"mine.find(ch => String(ch.phase) === "open") || mine[0] || null"#));
        assert!(channel_function("function contactLink(")
            .contains("channelOwner(ch) === String(c.owner)"));
        let owner = channel_function("function channelOwner(");
        assert!(owner.contains("ch.peer_owner"));
        assert!(owner.contains("OWNER_HEX.test(kept)"));
        // Choosing another person drops what was prepared for the previous one.
        let select = channel_function("function selectPanel(");
        assert!(
            select.contains("callRound++;"),
            "a call's note never follows to another panel"
        );
        assert!(select.contains("preparedChannel = null;"));
        assert!(select.contains("showOpenForm();"));
        // A refresh does not rebuild the list or the panel while nothing changed.
        assert!(channel_function("function paintContacts(")
            .contains("if (key === contactsKey) return;"));
        assert!(paint.contains("if (key === panelKey) return;"));
        // An opening is explained once: in the note for the side that asked,
        // in the panel for the other.
        let body = channel_function("function panelChannelBody(");
        assert!(
            body.contains(r#"const why = openNoted ? "" : `<p>${esc(channelDepthText())}</p>`;"#)
        );
        assert!(paint.contains("openNoted !== 0]);"));
        // One message at a time, and a success leaves by itself.
        let note = channel_function("function channelNote(");
        assert!(note.contains("clearTimeout(noteTimer);"));
        assert!(note.contains(r#"kind === "ok""#));
    }

    /// An opening channel shows its funding's confirmations block by block,
    /// one cell each, as a closing does (0.5.8): the panel of both sides.
    #[test]
    fn an_opening_shows_its_blocks_one_by_one() {
        let body = channel_function("function panelChannelBody(");
        let opening = &body[body
            .find(r#"if (phase === "opening" || phase === "funded"){"#)
            .unwrap()..];
        let opening = &opening[..opening.find("\n  }\n").unwrap()];
        assert!(opening.contains("openProgress(ch)"));
        assert!(opening.contains("segments(n, depth, true)"));
        let progress = channel_function("function openProgress(");
        assert!(progress.contains("tip - at + 1"));
        assert!(progress.contains("if (n > depth) n = depth;"));
    }

    /// The call of a contact is followed by the page (0.5.7): one press,
    /// then a check every few seconds that never dials twice, and the end
    /// of the call said in words — a contact that does not answer, or that
    /// no one can find — instead of "Calling this contact…" for ever.
    #[test]
    fn the_call_of_a_contact_is_followed_to_its_end() {
        assert!(PAGE.contains(r#"',"check":true}'"#));
        for status in [
            "connected",
            "dialing",
            "searching",
            "unreachable",
            "not_found",
        ] {
            assert!(
                PAGE.contains(&format!(r#"status === "{status}""#)),
                "{status}"
            );
        }
        assert!(PAGE.contains("if (round !== callRound) return;"));
    }

    /// 0.5.9: a call that does not go through is tried again by the page,
    /// every half minute for five minutes, the time to the next try in
    /// view; the words reassure rather than announce a failure; a contact
    /// that announced no address is told apart ("can call you"); and the
    /// countdown never rebuilds the note nor scrolls to it every second.
    #[test]
    fn a_call_that_does_not_go_through_is_tried_again_calmly() {
        let s = script();
        assert!(s.contains("const CALL_RETRY_FOR_MS = 300000;"));
        assert!(s.contains("const CALL_NEXT_TRY_S = 30;"));
        let click = &s[s.find("const started = Date.now();").expect("retry loop")..];
        let click = &click[..click.find("}catch(e){").unwrap()];
        assert!(click.contains("const st = await callOnce(o, round);"));
        assert!(click.contains("if (st === null) return;"));
        assert!(click.contains("Date.now() - started >= CALL_RETRY_FOR_MS"));
        assert!(click.contains("if (round !== callRound) return;"));
        let once = channel_function("async function callOnce(");
        assert!(once.contains(r#"',"check":true}'"#));
        assert!(once.contains("if (round !== callRound) return null;"));
        let paint = channel_function("function paintCall(");
        assert!(paint.contains(r#"line.textContent = "Next try in " + next + " s.";"#));
        for words in [
            "Trying to reach this contact…",
            "The wallet tries again by itself.",
            "This contact cannot receive calls yet",
            "But they can call you: ask them to press Connect on their side.",
            "This contact cannot be reached for now",
            "Nothing is lost",
        ] {
            assert!(paint.contains(words), "{words}");
        }
        for gone in [
            "This contact does not answer",
            "This contact cannot be found",
        ] {
            assert!(!PAGE.contains(gone), "{gone}");
        }
        assert!(PAGE.contains(r#"[/^Next try in (.+) s\.$/, "#));
    }

    /// 0.5.9: whether this wallet can be called, from the check of its own
    /// onion address, said on the Network page and the private-channel page.
    #[test]
    fn the_page_says_whether_contacts_can_call_this_wallet() {
        let words = channel_function("function reachWords(");
        for check in ["o.check === \"reachable\"", "o.check === \"unreachable\""] {
            assert!(words.contains(check), "{check}");
        }
        assert!(words.contains("Your address is being set up on the network"));
        assert!(PAGE.contains(r#"<p class="help" id="channel-reach" hidden></p>"#));
        assert!(PAGE.contains(r#"state.textContent = !active ? "" : reachWords(info);"#));
        let load = channel_function("async function loadChannels(");
        assert!(load.contains(r#"paintChannelReach(await call("getinfo"))"#));
    }

    /// My contacts (0.5.6): the book is read from the node, every name and
    /// note is escaped and never translated, adding asks for a confirmation
    /// first, removing too, and the payment recap names the contact.
    #[test]
    fn my_contacts_are_escaped_confirmed_and_translated() {
        let s = script();
        for call in [
            r#"call("addressbooklist")"#,
            r#"call("addressbookadd", {name: p.name, address: p.address, note: p.note})"#,
            r#"call("addressbookupdate", {"#,
            r#"call("addressbookremove", {address: e.address})"#,
        ] {
            assert!(s.contains(call), "missing: {call}");
        }
        let paint = &s[s.find("function paintBook(").unwrap()..];
        let paint = &paint[..paint.find("\n}").unwrap()];
        assert!(paint.contains(r#"<b translate="no">${esc(e.name)}</b>"#));
        assert!(paint.contains(r#"translate="no"> — ${esc(e.note)}</span>"#));
        assert!(paint.contains(r#"data-book-send="${esc(e.address)}""#));
        assert!(paint.contains(
            r#"<option value="${esc(e.address)}" translate="no">${esc((e.looks_like ? "⚠ " : "") + e.name)}</option>"#
        ));
        // Adding: the form only prepares; the button of the confirmation
        // saves.
        let form = &s[s
            .find(r#"getElementById("book-form").addEventListener"#)
            .unwrap()..];
        let form = &form[..form.find("\n});").unwrap()];
        assert!(
            !form.contains("addressbookadd"),
            "saved without a confirmation"
        );
        assert!(form.contains("Save this contact?"));
        assert!(s.contains("Yes, remove"));
        // The recap of a payment names the contact.
        assert!(s.contains(r#"<span class="v" translate="no">${esc(bookName(d.address))}</span>"#));
        // Every sentence of the book in French and in Japanese.
        let fr = table("I18N", "fr");
        let ja = table("I18N", "ja");
        for en in [
            "My contacts",
            "Add a contact",
            "Contact name",
            "Save this contact?",
            "Save this contact",
            "✓ Contact saved",
            "Choose a contact…",
            "Save this address in My contacts",
            "Remove this contact? The address itself is not affected.",
        ] {
            assert!(fr.contains_key(en), "no French for {en:?}");
            assert!(ja.contains_key(en), "no Japanese for {en:?}");
        }
        // The channel card is named apart, so the two books are not confused.
        assert!(PAGE.contains("<h2>My verified contacts</h2>"));
    }

    /// The backup check: the code goes to the node in one request, the page
    /// forgets it before the answer, and again when the tab changes; nothing
    /// stores it. The answer is yes or no.
    #[test]
    fn the_backup_code_is_checked_and_forgotten() {
        let s = script();
        let form = &s[s
            .find(r#"getElementById("backup-form").addEventListener"#)
            .unwrap()..];
        let form = &form[..form.find("\n});").unwrap()];
        let forget = form.find("forgetBackupCode();").unwrap();
        let call = form.find(r#"call("checkbackup""#).unwrap();
        assert!(
            forget < call,
            "the code is forgotten before the request leaves"
        );
        assert_eq!(s.matches(r#"call("checkbackup""#).count(), 1);
        assert!(s.contains(
            r#"if (name === "info") loadInfo();
  else {
    forgetBackupCode();
    backupSay("");"#
        ));
        assert!(form.contains(r#"r.matches === true && String(r.status) === "matches""#));
        assert!(!form.contains("localStorage") && !form.contains("sessionStorage"));
        assert!(PAGE.contains(
            r#"<input type="text" id="backup-field" spellcheck="false" autocomplete="off""#
        ));
    }

    /// 0.6.3: the backup check no longer writes any part of the code it did
    /// not show, nor helps whoever holds an almost complete one. The field
    /// shows a mask and never receives the code, pasting and dropping are
    /// refused, nothing can be copied out, the code is forgotten after two
    /// minutes without a keystroke and whenever the section, the tab or the
    /// page goes away, an answer goes after thirty seconds, and the answers
    /// are "good", "not right" and "too many attempts" — in every language.
    #[test]
    fn the_backup_field_is_masked_and_typed_only() {
        let s = script();
        let part = &s[s
            .find("// --- Checking the backup code against this wallet.")
            .unwrap()
            ..s.find("let heartbeat = setInterval(refresh, 6000);")
                .unwrap()];
        // The field only ever receives the mask, or nothing.
        let assigned: Vec<&str> = part
            .match_indices("field.value = ")
            .map(|(i, _)| {
                let rest = &part[i + "field.value = ".len()..];
                &rest[..rest.find(';').unwrap()]
            })
            .collect();
        assert!(!assigned.is_empty());
        for value in &assigned {
            assert!(
                ["backupMask(backupCode, backupClear)", "backupShown"].contains(value),
                "the field receives {value}"
            );
        }
        assert!(part.contains(r#"document.getElementById("backup-field").value = "";"#));
        assert!(!part.contains(".value = code") && !part.contains(".value = backupCode"));
        assert!(part.contains(
            r#"shown += (clear[i] && (i < head || i >= code.length - 4)) ? code[i] : "•";"#
        ));
        assert!(part.contains(r#"const BACKUP_PREFIXES = ["tq21seed1", "rq21seed1", "q21seed1"];"#));
        // Pasting and dropping refused, and said so; nothing copied out.
        assert!(part.contains(r#"field.addEventListener("paste", refuseBackupPaste);"#));
        assert!(part.contains(r#"field.addEventListener("drop", refuseBackupPaste);"#));
        assert!(part.contains(r#"for (const name of ["copy", "cut", "dragstart"]){"#));
        assert!(
            part.contains(r#"if (/^insertFrom(Paste|Drop)/.test(kind)) refuseBackupPaste(ev);"#)
        );
        let refuse = &part[part.find("function refuseBackupPaste(ev){").unwrap()..];
        let refuse = &refuse[..refuse.find("\n}").unwrap()];
        assert!(refuse.contains("ev.preventDefault();"));
        assert!(refuse.contains("Type the code from your sheet: pasting is not accepted here."));
        // Forgotten after two minutes, and wherever the field goes away.
        assert!(part.contains("const BACKUP_IDLE_MS = 120000;"));
        assert!(part.contains("const BACKUP_RESULT_MS = 30000;"));
        assert!(part.contains("}, BACKUP_IDLE_MS);"));
        assert!(part.contains("setTimeout(() => { out.innerHTML = \"\"; }, BACKUP_RESULT_MS)"));
        assert!(part.contains(r#"field.addEventListener("keydown", backupKeystroke);"#));
        assert!(part.contains(r#"getElementById("backup-check").addEventListener("toggle""#));
        assert!(part.contains("if (document.hidden) forgetBackupCode();"));
        assert!(part.contains(r#"window.addEventListener("pagehide", forgetBackupCode);"#));
        // The answers, and nothing of the old slip, in any language.
        let fr = table("I18N", "fr");
        let ja = table("I18N", "ja");
        for k in [
            "Check that the code written on your sheet is right, without changing anything in your wallet.",
            "Type it from your sheet: pasting is not accepted here. Only its beginning and its last four characters stay visible.",
            "This code is not right.",
            "Type the code from your sheet: pasting is not accepted here.",
            "Erased after two minutes without typing.",
            "Too many attempts. Wait a minute.",
            "✓ Your sheet is good!",
            "It gets this wallet back. Keep it somewhere safe, away from the computer.",
        ] {
            assert!(PAGE.contains(k), "missing: {k}");
            assert!(fr.contains_key(k) && ja.contains_key(k), "untranslated: {k}");
        }
        for gone in [
            "slip",
            "you typed",
            "was expected",
            "A copying mistake",
            "you are shown where",
            "correct the sheet",
            "another_wallet",
            "other_network",
            "an_address",
        ] {
            assert!(!part.contains(gone), "still in the check: {gone}");
        }
        for gone in [
            "vous avez tapé",
            "on attendait",
            "erreur de recopie",
            "on vous montre où",
            "と入力されていますが",
            "その場所を示します",
        ] {
            assert!(!PAGE.contains(gone), "still in the page: {gone}");
        }
    }

    /// The backup field, run as the page runs it: a code typed in full, then
    /// erased from the end, or from just after the four characters shown at
    /// its start. No character ever shown as a dot is shown again. The mask
    /// used to follow the code alone: each Backspace moved the four clear
    /// characters at the end one place left, and fifty of them read the
    /// whole hidden part. Typed again, a character shows as it did.
    ///
    /// Runs the page's own functions under `node`; where `node` cannot be
    /// started, says so and checks nothing more.
    #[test]
    fn erasing_the_backup_field_never_shows_a_hidden_character() {
        let s = script();
        let part = &s[s.find("const BACKUP_PREFIXES").unwrap()..];
        let part = &part[..part.find("(function(){").unwrap()];
        let harness = r#"
const field = { value: "", selectionStart: 0, setSelectionRange(a){ this.selectionStart = a; } };
const out = { innerHTML: "" };
const document = { activeElement: field, getElementById: id => id === "backup-field" ? field : out };
globalThis.setTimeout = () => 0;
globalThis.clearTimeout = () => {};
"#;
        let attack = r#"
const code = "tq21seed1" + "qpzry9x8gf2tvdw0s3jn54khce6mua7l".repeat(2);
let orig = [];
function visible(){
  const s = new Set();
  for (let i = 0; i < field.value.length; i++) if (field.value[i] !== "•") s.add(orig[i]);
  return s;
}
function type(ch){
  const c = field.selectionStart;
  field.value = field.value.slice(0, c) + ch + field.value.slice(c);
  field.selectionStart = c + ch.length;
  orig.splice(c, 0, orig.length ? Math.max(...orig) + 1 : 0);
  backupEdited();
}
function backspace(){
  const c = field.selectionStart;
  field.value = field.value.slice(0, c - 1) + field.value.slice(c);
  field.selectionStart = c - 1;
  orig.splice(c - 1, 1);
  backupEdited();
}
function attack(name, caret, times){
  forgetBackupCode();
  orig = [];
  field.selectionStart = 0;
  for (const ch of code) type(ch);
  if (backupCode !== code) throw new Error(name + ": typed " + backupCode);
  const shown = visible();
  const hidden = [...Array(code.length).keys()].filter(i => !shown.has(i));
  if (hidden.length < 50) throw new Error(name + ": only " + hidden.length + " hidden");
  field.selectionStart = caret;
  for (let k = 0; k < times; k++){
    backspace();
    for (const i of visible()) if (!shown.has(i)){
      throw new Error(name + ": character " + i + " shown after " + (k + 1) + " erased");
    }
  }
  const left = orig.map(i => code[i]).join("");
  if (backupCode !== left) throw new Error(name + ": the code is " + backupCode + ", not " + left);
  // Typed again: shown as before.
  const ch = code[orig.length];
  field.selectionStart = field.value.length;
  type(ch);
  if (field.value[field.value.length - 1] !== ch) throw new Error(name + ": a typed character hidden");
}
attack("from the end", code.length, 50);
attack("after the start", "tq21seed1".length + 4, "tq21seed1".length + 4);
console.log("no hidden character shown");
"#;
        let path = std::env::temp_dir().join(format!("q21-backup-field-{}.js", std::process::id()));
        std::fs::write(&path, format!("{harness}\n{part}\n{attack}")).unwrap();
        let run = std::process::Command::new("node").arg(&path).output();
        let _ = std::fs::remove_file(&path);
        let Ok(run) = run else {
            eprintln!("node cannot be started: the backup field was not run");
            return;
        };
        let said = String::from_utf8_lossy(&run.stdout).to_string()
            + &String::from_utf8_lossy(&run.stderr);
        assert!(
            run.status.success() && said.contains("no hidden character shown"),
            "{said}"
        );
    }

    /// A clock running late is said at the top of every tab, from the node's
    /// own observation, and the banner goes once peers no longer show it.
    #[test]
    fn a_late_clock_is_announced() {
        assert!(PAGE.contains(r#"<div id="clock-banner" class="warn" hidden>"#));
        let s = script();
        assert!(s.contains(r#"document.getElementById("clock-banner").hidden = !(late > 0);"#));
        assert!(
            s.contains("info.clock_behind_seconds == null ? 0 : Number(info.clock_behind_seconds)")
        );
    }

    /// Gathering small coins shows what it gathers and its fee before it
    /// happens; the fee shown is the most the node may take.
    #[test]
    fn gathering_coins_shows_its_fee_first() {
        let s = script();
        assert!(s.contains(r#"call("consolidate", '{"preview":true}')"#));
        assert!(s.contains(r#"call("consolidate", '{"max_fee":' + p.fee.toString() + '}')"#));
        assert!(!s.contains(r#"call("consolidate", "{}")"#));
        let preview = s
            .find(r#"call("consolidate", '{"preview":true}')"#)
            .unwrap();
        let confirm = s.find(r##"closest("#gather-confirm")"##).unwrap();
        let send = s.find(r#"call("consolidate", '{"max_fee""#).unwrap();
        assert!(preview < confirm && confirm < send);
    }

    /// A reference is shortened on screen, whole in its title and its copy.
    #[test]
    fn a_reference_is_shortened_but_whole_underneath() {
        let s = script();
        let short = &s[s.find("function shortRef(").expect("shortRef")..];
        let short = &short[..short.find("\n}").unwrap()];
        assert!(short.contains("slice(0, 10)"));
        assert!(short.contains("slice(-6)"));
        assert!(s.contains(
            r#"<span class="short" title="${esc(m.txid)}">${esc(shortRef(m.txid))}</span>"#
        ));
        assert!(PAGE.contains("td.ref .short{display:block;white-space:nowrap"));
    }

    /// The other side offline: the close dialog offers both ways, each with
    /// its wait in blocks and in time, and prepares nothing that could only be
    /// refused (user report, 0.6.0 deployment).
    #[test]
    fn closing_while_the_other_side_is_offline_shows_both_waits() {
        let choices = channel_function("function closeChoices(");
        assert!(choices.contains("1. Wait for it to reconnect"));
        assert!(choices.contains("2. Close alone now"));
        assert!(choices.contains("your share comes back after one confirmation, \" +"));
        assert!(choices.contains("safety delay: \" + d + \" blocks, \" + blocksDuration(d"));
        assert!(choices.contains("data-channel-force"));
        assert!(choices.contains("data-channel-back"));
        let dialog = channel_function("function paintCloseDialog(");
        let offline = dialog.find("if (!peerOf(ch)){").expect("offline branch");
        let prepared = dialog
            .find("preparedChannel = {kind: \"close\"")
            .expect("prepared");
        assert!(
            offline < prepared,
            "a close is prepared before the peer is checked"
        );
        assert!(dialog.contains("closeChoices(cid, true)"));
        let offer = channel_function("function forceOffer(");
        assert!(offer.contains("if (!alone) return closeChoices(cid, false);"));
    }

    /// A channel still closing while a new one is open with the same person
    /// stays in sight: in the panel of the other one, and in the list of all
    /// channels, from which it comes into the panel by its id (user report,
    /// 0.6.0 deployment).
    #[test]
    fn a_second_channel_with_the_same_person_stays_in_sight() {
        let others = channel_function("function otherChannels(");
        assert!(
            others.contains("x !== ch && !channelDone(x) && channelOwner(x) === String(c.owner)")
        );
        let paint = channel_function("function paintPanel(");
        assert!(paint.contains(
            "panelChannelBody(ch, c || contactOfChannel(ch)) + otherChannelsNote(others)"
        ));
        assert!(paint
            .contains("others.map(x => [String(x.channel_id), String(x.phase), releaseLeft(x)])"));
        let rows = channel_function("function paintChannels(");
        assert!(rows.contains("return !c || contactLink(c) !== ch;"));
        assert!(rows.contains("all.hidden = !unseen.length;"));
        assert!(rows.contains("data-show-channel="));
        let s = channel_script();
        assert!(s.contains("selectPanel(main ? String(c.owner) : null, main ? null : cid);"));
        assert!(s.contains(
            "if (CHANNEL_ID.test(b.dataset.showChannel)) selectPanel(null, b.dataset.showChannel);"
        ));
    }

    /// Campaign 14, T5-3: the page says nobody but the holder ever needs the
    /// backup code, and that no website can test it.
    #[test]
    fn the_page_says_nobody_ever_needs_the_backup_code() {
        let page = normalized_page();
        let fr = table("I18N", "fr");
        let ja = table("I18N", "ja");
        for k in [
            "Nobody needs this code but you: not someone helping you, not the project, not a website, not a program that talks with you. Anyone who asks for it wants your funds. It is only ever typed on this computer: on the first screen of a new wallet, to restore it, and in the test below.",
            "No website can do this test. If any other page asks for your code, close it.",
        ] {
            assert!(page.contains(k), "missing: {k}");
            assert!(fr.contains_key(k) && ja.contains_key(k), "untranslated: {k}");
        }
        assert!(PAGE.contains(r#"<input type="text" id="backup-field""#));
    }

    /// Campaign 14, RT2-1: the page does not promise a channel's share back
    /// after a restore without saying that the other person closes at the
    /// state they choose.
    #[test]
    fn the_page_does_not_promise_a_channel_share_after_a_restore() {
        let page = normalized_page();
        let k = "If a private channel was open, your share comes back to your balance when the other person closes it. They close at the state they choose: a restored wallet can no longer contest an older one.";
        assert!(page.contains(k));
        assert!(!page.contains("your share also comes back to your balance"));
        assert!(table("I18N", "fr").contains_key(k) && table("I18N", "ja").contains_key(k));
    }

    /// Campaign 14, T5-4: a verification this wallet did not start, with a
    /// caller it has no name for, is announced, and "The words match" needs a
    /// tick; "The words differ" does not.
    #[test]
    fn an_unsolicited_verification_is_announced_and_needs_a_tick() {
        let s = script();
        let card = &s[s.find("function verifyCard(").unwrap()
            ..s.find("function paintVerifications(").unwrap()];
        assert!(card.contains("v.initiator === false && !(known && known.verified)"));
        assert!(card.contains("You did not start this verification"));
        assert!(card.contains("data-verify-ack"));
        let click = &s[s.find(r#"closest("button[data-verify-no]")"#).unwrap()..];
        let click = &click[..click.find(r#"call("contactconfirm""#).unwrap()];
        assert!(
            click.contains("yes && ack && !ack.checked"),
            "the match is sent without the tick"
        );
    }

    /// Campaign 14, T5-6: the send recap shows the address in groups and flags
    /// a recipient that is not a contact.
    #[test]
    fn the_send_recap_groups_the_address_and_flags_a_stranger() {
        let s = script();
        assert!(!s.contains(
            r#"<span class="k">Recipient</span><span class="v">${esc(d.address)}</span>"#
        ));
        assert!(s.contains("chunks(d.address, 8)"));
        let k = "Not in your contacts. Compare the whole address with the person, group by group: a program can replace a copied address with one that starts and ends the same.";
        assert!(s.contains(k));
        assert!(table("I18N", "fr").contains_key(k) && table("I18N", "ja").contains_key(k));
    }

    /// Campaign 14, T5-9: closing alone always mentions a restored copy and
    /// being told to close, whether or not the peer claimed anything.
    #[test]
    fn closing_alone_always_mentions_a_restored_copy_and_being_told_to() {
        let d = channel_function("function paintForceDialog(");
        let fixed = &d[d.find("Use this only if the peer is gone").unwrap()..];
        assert!(fixed.contains("has ever been replaced by a copy since the channel opened"));
        assert!(fixed.contains("If someone told you to close alone"));
        assert!(!fixed.contains("never loses funds"));
    }

    /// 0.6.6: the send form chooses a speed; the fee is recalculated for it,
    /// from one of three fixed words, and every new text is translated.
    #[test]
    fn the_send_form_chooses_a_speed() {
        assert!(PAGE.contains(r#"<select id="priority-field">"#));
        for v in ["economy", "normal", "fast"] {
            assert!(PAGE.contains(&format!(r#"<option value="{v}""#)), "{v}");
        }
        let s = script();
        assert!(s.contains(r#"',"priority":"' + priority + '"}'"#));
        assert!(s.contains(r#"["economy", "normal", "fast"].includes(chosen)"#));
        assert!(s.contains(
            r#"getElementById("priority-field").addEventListener("change", estimateFee)"#
        ));
        let (fr, ja) = (table("I18N", "fr"), table("I18N", "ja"));
        for k in [
            "Speed",
            "Economy: may wait several blocks",
            "Normal",
            "Fast: next block, pays more",
            "The fee follows the speed. When the network is busy, Fast pays more to go first.",
            "The network is full: getting in now costs more than the wallet pays on its own. Wait a few blocks, or type a fee yourself.",
        ] {
            assert!(fr.contains_key(k) && ja.contains_key(k), "{k}");
        }
        // Above the cap, the fee field is emptied, never filled with what
        // the network asks (review of 0.6.6).
        let above = s
            .find("if (f.above_automatic_cap){")
            .expect("above the cap");
        let rest = &s[above..];
        let filled = rest.find("value = f.suggested_fee.q21").unwrap();
        assert!(rest[..filled].contains(r#"getElementById("fee-field").value = "";"#));
        assert!(rest[..filled].contains("} else {"));
        assert!(
            !s.contains("required_fee.q21;"),
            "never written in the field"
        );
    }

    /// 0.6.6: a pending payment of ours offers to be accelerated; the extra
    /// fee is shown first and nothing is signed, the confirmation sends it
    /// as the most the node may take; every new text is translated.
    #[test]
    fn a_pending_payment_can_be_accelerated() {
        assert!(PAGE.contains(r#"<div id="bump-zone"></div>"#));
        let s = script();
        assert!(s.contains(
            r#"if (m.pending && m.kind === "send" && /^[0-9a-f]{64}$/.test(String(m.txid))){"#
        ));
        assert!(s.contains(r#"data-bump="${esc(m.txid)}">Accelerate</button>"#));
        let preview = s
            .find(r#"call("bumpfee", '{"txid":"' + txid + '","preview":true}')"#)
            .expect("preview");
        let confirm = s
            .find(r#"call("bumpfee", '{"txid":"' + p.txid + '","max_fee":' + p.fee.toString() + '}')"#)
            .expect("confirmation");
        assert!(preview < confirm);
        let (fr, ja) = (table("I18N", "fr"), table("I18N", "ja"));
        for k in [
            "Accelerate",
            "Accelerate this payment",
            "A new transaction from your wallet to itself spends the change of this payment and pays for both: miners take them together, in one of the next blocks.",
            "Extra fee",
            "Accelerating…",
            "✓ Payment accelerated",
            "Both should be confirmed in one of the next blocks.",
            "This payment could not be accelerated",
        ] {
            assert!(s.contains(k), "{k}");
            assert!(fr.contains_key(k) && ja.contains_key(k), "{k}");
        }
    }
    /// Screenshot of 27/12/2026, French wallet: "next release: 8.29882286 Q21
    /// in 1 bloc(s), soit environ 2 min — at block 12792". The generic pattern
    /// for "… block(s), about …" came first in the list and caught the whole
    /// sentence, so the dedicated one never ran. Patterns are tried in order:
    /// the specific sentence must come before the generic tail it contains.
    #[test]
    fn the_next_release_sentence_is_translated_whole() {
        let s = script();
        for lang in ["\"fr\": [", "\"ja\": ["] {
            let start = s.find(lang).expect("pattern list");
            let list = &s[start..];
            let specific = list
                .find(r"[/^next release: (.+) Q21 in (.+) block\(s\), about (.+) — at block (.+)$/")
                .expect("next release pattern");
            let generic = list
                .find(r"[/^(.+) block\(s\), about (.+)$/")
                .expect("generic pattern");
            assert!(
                specific < generic,
                "{lang} the generic pattern hides the next release sentence"
            );
        }
    }

    /// Screenshot of 27/12/2026: block 12789 read 09:56 in the Mine tab and
    /// 08:56:51 in the Activity tab, the second in UTC without saying so. Every
    /// date on the page is local time, in the locale of the chosen language.
    #[test]
    fn the_activity_dates_are_local_time() {
        let s = script();
        assert!(!s.contains("toISOString"), "a date is shown in UTC");
        assert!(s.contains(
            r#"const date = t => new Date(Number(t) * 1000).toLocaleString(q21Locale(), "#
        ));
    }
    /// Wallet V1 (27/12/2026): the page opens in the simple mode at every
    /// launch, and the choice of mode is not kept in the browser — the
    /// storage rule of this page stays whole.
    #[test]
    fn the_wallet_opens_in_the_simple_mode_without_storing_it() {
        assert!(PAGE.contains(r#"<body class="mode-simple">"#));
        assert!(
            PAGE.contains(r#"<div class="modes" id="modes" role="group" aria-label="Display">"#)
        );
        assert!(PAGE.contains(r#"data-mode="simple" aria-pressed="true">Simple</button>"#));
        assert!(PAGE.contains(r#"data-mode="full" aria-pressed="false">Full</button>"#));
        let s = script();
        assert!(s.contains(r#"let MODE = "simple";"#));
        assert!(s.contains(r#"setMode("simple");"#));
        let f = &s[s.find("function setMode(m){").expect("setMode")..];
        let f = &f[..f.find("\n}").expect("end of setMode")];
        assert!(
            !f.contains("Storage") && !f.contains("storage("),
            "the mode is stored"
        );
    }

    /// Every function of the wallet stays: the simple mode only adds a door.
    /// Its buttons lead to views of the full mode, and the eight views are
    /// all still there.
    #[test]
    fn the_simple_mode_keeps_every_function_one_click_away() {
        let simple = &PAGE[PAGE.find(r#"<section id="simple""#).expect("simple mode")..];
        let simple = &simple[..simple.find("</section>").expect("end of simple mode")];
        let views = [
            "balance", "mine", "receive", "network", "send", "channels", "activity", "info",
        ];
        let mut seen = 0;
        let mut rest = simple;
        while let Some(i) = rest.find(r#"data-full=""#) {
            rest = &rest[i + 11..];
            let target = &rest[..rest.find('"').expect("end of target")];
            assert!(
                views.contains(&target),
                "the simple mode leads nowhere: {target}"
            );
            seen += 1;
        }
        assert!(seen >= 4, "the simple mode no longer opens the full views");
        for v in views {
            assert!(
                PAGE.contains(&format!(r#"id="view-{v}""#)),
                "view lost: {v}"
            );
        }
        assert!(
            PAGE.contains(r#"<nav class="tabs" id="tabs""#),
            "the full mode lost its tabs"
        );
    }

    /// The simple mode shows two decimals, cut and never rounded up, from
    /// the exact amount in units, with `BigInt` throughout.
    #[test]
    fn the_simple_amount_is_cut_never_rounded() {
        let s = script();
        let f = &s[s
            .find("function simpleAmount(units){")
            .expect("simpleAmount")..];
        let f = &f[..f.find("\n}").expect("end of simpleAmount")];
        assert!(f.contains("const u = BigInt(units);"));
        assert!(f.contains("const cents = (a % UNITS_PER_Q21) / 1000000n;"));
        for forbidden in ["toFixed", "Math.round", "Number("] {
            assert!(
                !f.contains(forbidden),
                "the simple amount goes through a float: {forbidden}"
            );
        }
    }

    /// The official logo is drawn in the page itself, once, and reused: in
    /// the bar and as the mining button. Nothing is loaded to show it.
    #[test]
    fn the_logo_is_drawn_in_the_page() {
        assert_eq!(
            PAGE.matches(r#"<symbol id="q21-logo" viewBox="0 0 340 340">"#)
                .count(),
            1
        );
        assert_eq!(PAGE.matches(r##"<use href="#q21-logo"/>"##).count(), 2);
        assert!(PAGE.contains(r#"<button type="button" class="s-logo" id="s-mine" aria-pressed="false" aria-label="Start or stop mining">"#));
        let s = script();
        assert!(s.contains(r#"const st = await call("setmining", {active: want});"#));
    }

    /// The simple mode has its own four screens, and none of them is
    /// remembered: each launch opens on Home.
    #[test]
    fn the_simple_mode_has_four_screens() {
        for (screen, word) in [
            ("home", "Home"),
            ("send", "Send"),
            ("receive", "Receive"),
            ("history", "History"),
        ] {
            assert!(
                PAGE.contains(&format!(r#"<div class="s-screen" id="s-{screen}""#)),
                "screen lost: {screen}"
            );
            assert!(
                PAGE.contains(&format!(r#"<button type="button" data-s="{screen}""#)),
                "no button for {screen}"
            );
            assert!(
                PAGE.contains(&format!("<span>{word}</span></button>")),
                "unnamed button: {screen}"
            );
        }
        let s = script();
        assert!(s.contains(r#"const S_SCREENS = ["home", "send", "receive", "history"];"#));
        let f = &s[s.find("function showSimple(name){").expect("showSimple")..];
        let f = &f[..f.find("\n}").expect("end of showSimple")];
        assert!(
            !f.contains("Storage") && !f.contains("storage("),
            "the screen is stored"
        );
        // The balance card leads to the simple screens, not to the full mode.
        assert!(PAGE.contains(r#"class="s-dark" data-s-go="receive""#));
        assert!(PAGE.contains(r#"class="s-outline" data-s-go="send""#));
        assert!(PAGE.contains(r#"class="s-link" data-s-go="history">See all</button>"#));
    }

    /// The simple send shows the node's exact figures before anything is
    /// signed, then sends with the fee shown as a ceiling: the fee paid can
    /// never be above the fee read.
    #[test]
    fn the_simple_send_shows_exact_figures_and_caps_the_fee() {
        let s = script();
        let f = &s[s
            .find("async function simplePrepare(address, units){")
            .expect("simplePrepare")..];
        let f = &f[..f.find("\n}").expect("end of simplePrepare")];
        assert!(f.contains(r#"call("preparesend", '{"address":' + JSON.stringify(address) +"#));
        assert!(
            f.contains(r#"',"units":' + units.toString() + ',"priority":"' + priority + '"}');"#)
        );
        assert!(f.contains(r#"const priority = ["economy", "normal", "fast"].includes(sPriority) ? sPriority : "normal";"#));
        assert!(
            f.contains(r#"spendable = sendableOf(await call("getbalance"));"#),
            "the balance is not read again"
        );
        assert!(f.contains("if (total > spendable){"));
        assert!(
            f.find("if (units > spendable){")
                .expect("amount checked against the balance")
                < f.find(r#"call("preparesend""#).expect("preparesend"),
            "an amount above the balance reaches the node before being refused"
        );
        assert!(
            f.contains("const to = String(p.address);"),
            "the address paid is not the one the node read"
        );
        assert!(
            f.contains("sPrepared = {address: to, units: units, fee: fee, priority: priority, spendable: spendable};")
        );
        let g = &s[s
            .find(r#"document.getElementById("s-send-now").addEventListener("click""#)
            .expect("send now")..];
        let g = &g[..g.find("\n});").expect("end of send now")];
        assert!(
            g.contains(r#"',"max_fee":' + p.fee.toString() + '}';"#),
            "the fee shown is not a ceiling"
        );
        assert!(g.contains(r#"',"units":' + p.units.toString() +"#));
        assert!(!g.contains(r#""fee":"#), "a fee is written by hand");
        assert!(g.contains(r#"call("sendtoaddress", params)"#));
        for forbidden in ["Number(", "parseFloat", "toFixed"] {
            assert!(
                !f.contains(forbidden) && !g.contains(forbidden),
                "money through a float: {forbidden}"
            );
        }
    }

    /// The simple send keeps every safeguard of the full one: the amount in
    /// units, its floor, the address in groups, the stranger and the
    /// look-alike name flagged.
    #[test]
    fn the_simple_send_keeps_the_safeguards() {
        let s = script();
        let f = &s[s
            .find(r#"document.getElementById("s-send-form").addEventListener("submit""#)
            .expect("review")..];
        let f = &f[..f.find("\n});").expect("end of review")];
        assert!(
            f.contains(r#"const units = unitsFromQ21(document.getElementById("s-amount").value);"#)
        );
        assert!(f.contains(
            r#"if (units < 10000n) return refuse("The minimum amount is 0.0001 Q21.");"#
        ));
        assert!(f.contains(
            r#"if (units <= 0n) return refuse("The amount must be greater than zero.");"#
        ));
        let p = &s[s
            .find("function paintSimpleRecap(){")
            .expect("paintSimpleRecap")..];
        let p = &p[..p.find("\n}").expect("end of paintSimpleRecap")];
        assert!(
            p.contains("chunks(p.address, 8)"),
            "the address is not shown in groups"
        );
        assert!(p.contains(
            "Not in your contacts. Compare the whole address with the person, group by group"
        ));
        assert!(p.contains(
            "This name looks like another contact's. Check the address character by character."
        ));
        assert!(PAGE.contains("<h3>A payment is final</h3>"));
        assert_eq!(
            PAGE.matches(r#"<button type="button" class="s-go" id="s-send-now">Send now</button>"#)
                .count(),
            1
        );
    }

    /// A payment whose request got no answer is never called refused: the
    /// node may have sent it. And once it has left, the receipt is written
    /// outside the request, so a fault while writing it cannot read as a
    /// refusal.
    #[test]
    fn an_unanswered_payment_is_not_called_refused() {
        let s = script();
        let g = &s[s
            .find(r#"document.getElementById("s-send-now").addEventListener("click""#)
            .expect("send now")..];
        let g = &g[..g.find("\n});").expect("end of send now")];
        assert!(g.contains(
            "    r = await call(\"sendtoaddress\", params);\n  }catch(e){\n    failure = e;"
        ));
        assert!(g.contains("/the wallet does not answer|the wallet has stopped/i.test(m)"));
        assert!(g.contains("The wallet did not answer: the payment may have left. Look at History before sending again."));
        let unknown = &g[g.find("Result unknown").expect("result unknown")..];
        let unknown = &unknown[..unknown.find("return;").expect("its end")];
        assert!(
            !unknown.contains("No funds"),
            "an unanswered payment is said not to have moved"
        );
        assert!(g.contains(r#"if (!document.getElementById("s-confirm").hidden) out.innerHTML"#));
        assert!(g.contains("!sPrepared && !sSendBusy) showSimple(\"history\")"));
        assert!(g.contains(r#"p.priority === "economy" || !!(r && r.may_wait)"#));
    }

    /// Lists that arrive late do not overwrite newer ones: the History filter
    /// and the Receive address answer the last request only, and one address
    /// is requested at a time.
    #[test]
    fn late_answers_do_not_overwrite_newer_ones() {
        let s = script();
        let h = &s[s
            .find("async function simpleHistoryLoad(reset){")
            .expect("history")..];
        let h = &h[..h.find("\n}").expect("end of history")];
        assert!(h.contains("const round = ++sHistoryRound;"));
        assert_eq!(h.matches("if (round !== sHistoryRound) return;").count(), 2);
        assert!(
            !h.contains("Busy) return"),
            "a click during a load is dropped"
        );
        let r = &s[s
            .find("async function simpleReceiveOpen(){")
            .expect("receive")..];
        let r = &r[..r.find("\n}").expect("end of receive")];
        assert!(r.contains("if (round !== sReceiveRound) return;"));
        assert!(r.contains("} else if (!sAsking){"));
        let n = &s[s
            .find(r#"document.getElementById("s-new-address").addEventListener("click""#)
            .expect("new address")..];
        let n = &n[..n.find("\n});").expect("end of new address")];
        assert!(n.contains("if (sAsking) return;"));
        assert!(n.contains("if (round === sReceiveRound) paintSimpleReceive"));
    }

    /// The simple Home warns, as the Mine tab does, that a reachable node
    /// mining without Tor sends its blocks from the owner's address.
    #[test]
    fn the_simple_home_warns_when_mining_is_exposed() {
        assert!(PAGE.contains(r#"<div class="warn" id="s-mining-warning" hidden></div>"#));
        let s = script();
        let f = &s[s
            .find("function paintSimpleMining(state){")
            .expect("paintSimpleMining")..];
        let f = &f[..f.find("\n}").expect("end of paintSimpleMining")];
        assert!(f.contains(
            r#"paintExposure("s-mining-warning", on && !!state.reachable && !state.tor);"#
        ));
    }

    /// From 700 px the bar of the simple mode sits in the page, under the
    /// sticky header, not above it.
    #[test]
    fn the_simple_bar_stays_under_the_header() {
        assert!(PAGE.contains(".s-nav{position:static;z-index:auto;"));
        let s = script();
        assert!(
            s.contains("button.__q21label = label;"),
            "a second copy press keeps \"copied\""
        );
    }

    /// The QR code is drawn in the page, element by element, from the rules
    /// of the standard: nothing is loaded, and no markup is built from the
    /// address.
    #[test]
    fn the_qr_code_is_drawn_in_the_page() {
        let s = script();
        let f = &s[s.find("function qrMatrix(text){").expect("qrMatrix")..];
        let f = &f[..f.find("\n}\n").expect("end of qrMatrix")];
        // Level M, versions 1 to 10: correction codewords and blocks.
        assert!(f.contains("const ECC = [0, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26];"));
        assert!(f.contains("const BLOCKS = [0, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5];"));
        // The field, the format and version codes, the format mask.
        for constant in ["0x11D", "0x537", "0x5412", "0x1F25", "0xEC", "0x11"] {
            assert!(f.contains(constant), "QR constant lost: {constant}");
        }
        let g = &s[s.find("function qrSvg(text){").expect("qrSvg")..];
        let g = &g[..g.find("\n}\n").expect("end of qrSvg")];
        assert!(g.contains(r#"document.createElementNS(ns, "svg")"#));
        assert!(
            !g.contains("innerHTML"),
            "the QR code is assembled as markup"
        );
        assert!(s.contains("box.replaceChildren(qrSvg(address));"));
        assert!(PAGE.contains(
            r#"<div class="s-qr" id="s-qr" role="img" aria-label="QR code of your address"></div>"#
        ));
    }

    /// A filter clicked shows at once, on both screens: the list before it
    /// leaves the screen, and the click is not dropped because a refresh is
    /// on its way; the answer to the older question is not shown.
    #[test]
    fn a_filter_clicked_is_always_seen() {
        let s = script();
        let part = |from: &str| {
            let f = &s[s.find(from).expect("the part")..];
            f[..f.find("\n});").expect("its end")].to_string()
        };
        let simple = part(r#"document.getElementById("s-kinds").addEventListener("#);
        let clear = simple.find("Loading…").expect("the list before is left");
        assert!(clear < simple.find("simpleHistoryLoad(true)").unwrap());
        let full = part(r#"document.getElementById("activity-filters").addEventListener("#);
        let clear = full.find("Loading…").expect("the list before is left");
        assert!(clear < full.find("loadActivity(true)").unwrap());
        let load = &s[s.find("async function loadActivity(chosen){").unwrap()..];
        assert!(load.contains("if (activityLoading && !chosen) return;"));
        assert_eq!(
            load.matches("if (round !== activityRound) return;").count(),
            2
        );
    }

    /// The History screen asks the node to filter, with one of four fixed
    /// words, and writes its dates in local time.
    #[test]
    fn the_simple_history_filters_at_the_node() {
        let s = script();
        let f = &s[s
            .find("async function simpleHistoryLoad(reset){")
            .expect("history")..];
        let f = &f[..f.find("\n}").expect("end of history")];
        assert!(f.contains(
            r#"const kind = ["all", "send", "receive", "mining"].includes(sKind) ? sKind : "all";"#
        ));
        assert!(f.contains(
            r#"call("listtransactions", '{"limit":' + limit + ',"kind":"' + kind + '"}')"#
        ));
        // A fee of a few units is written whole, never as "0.00".
        let r = &s[s
            .find("function simpleRowAmount(units, outgoing){")
            .expect("simpleRowAmount")..];
        let r = &r[..r.find("\n}").expect("end of simpleRowAmount")];
        assert!(r.contains("if (a === 0n || (a >= 1000000n && !(outgoing && a % 1000000n !== 0n))) return simpleAmount(u);"));
        assert!(r.contains(r#"String(a).padStart(8, "0").replace(/0+$/, "")"#));
        assert!(!r.contains("Number(") && !r.contains("toFixed"));
        let row = &s[s
            .find("function simpleMoveRow(m, long){")
            .expect("simpleMoveRow")..];
        let row = &row[..row.find("\n}").expect("end of simpleMoveRow")];
        assert!(
            row.contains("simpleRowAmount(unitsOf(m.net_out), true)"),
            "an amount sent is cut"
        );
        assert!(row.contains("simpleRowAmount(unitsOf(m.received), false)"));
        let w = &s[s.find("function longWhen(ts){").expect("longWhen")..];
        let w = &w[..w.find("\n}").expect("end of longWhen")];
        assert!(w.contains("toLocaleString(q21Locale(),"));
        assert!(!w.contains("timeZone"), "the date is not local");
    }

    /// The script of the payments kept waiting while the network is full,
    /// from its heading to the simple mode.
    fn hold_script() -> &'static str {
        let s = script();
        let a = s
            .find("// Payments kept waiting while the network is full")
            .expect("the section of payments kept waiting");
        let b = a + s[a..]
            .find("// Simple mode (wallet V1)")
            .expect("the simple mode after it");
        &s[a..b]
    }

    /// A function of the page's script, whole: one line when it fits on one,
    /// else up to its closing brace at the start of a line.
    fn js_function(head: &str) -> &'static str {
        let s = script();
        let d = s.find(head).unwrap_or_else(|| panic!("no {head}"));
        let line = d + s[d..].find('\n').expect("end of line");
        if s[d..line].trim_end().ends_with('}') {
            return &s[d..line];
        }
        let f = d + s[d..].find("\n}\n").expect("its end") + 2;
        &s[d..f]
    }

    /// 0.6.7: a send refused because the network is full offers to keep the
    /// payment; any other refusal stays a refusal. The offer comes from one
    /// dialog, opened by the three ways a payment leaves the page: the simple
    /// review, the simple "Send now", and the full Send tab.
    #[test]
    fn a_full_network_offers_to_keep_the_payment_and_nothing_else_does() {
        let f = js_function("function holdWanted(message){");
        assert!(
            f.contains("return /^the mempool is full/i.test(String(message).trim());"),
            "the offer is no longer tied to the node's words for a full network: {f}"
        );
        // The node's words for this case, as rpc.rs writes them.
        let rpc = include_str!("rpc.rs");
        for words in [
            "\"the mempool is full: getting in now takes {entry} per thousand weight units",
            "N::NoRoom => \"the mempool is full of payments it keeps",
        ] {
            assert!(rpc.contains(words), "the node no longer says: {words}");
        }
        let s = script();
        assert_eq!(s.matches("async function holdOffer(").count(), 1);
        assert_eq!(
            s.matches("holdOffer({").count(),
            4,
            "the dialog is not opened by exactly the four ways a payment is refused for a full network"
        );
        assert_eq!(PAGE.matches(r#"id="hold-dialog""#).count(), 1);

        // The simple review: preparesend refused.
        let prepare = js_function("async function simplePrepare(address, units){");
        let offer = prepare
            .find("if (holdWanted(e.message)){\n      await holdOffer({destinations: [{address: address, units: units}], priority: priority, out: out,\n                       mode: \"simple\"")
            .expect("the simple review does not offer to keep the payment");
        let plain = prepare
            .find("out.innerHTML = simpleProblemCard(\"Payment not prepared\", e.message);\n    return;\n  }\n  const fee")
            .expect("other refusals of the review are no longer shown");
        assert!(offer < plain);

        // The simple "Send now": sendtoaddress refused.
        let g = &s[s
            .find(r#"document.getElementById("s-send-now").addEventListener("click""#)
            .expect("send now")..];
        let g = &g[..g.find("\n});").expect("end of send now")];
        let offer = g
            .find("if (holdWanted(m)){")
            .expect("\"Send now\" does not offer to keep the payment");
        assert!(g[offer..].contains("await holdOffer({destinations: [{address: p.address, units: p.units}], priority: p.priority, out: out,\n                         mode: \"simple\""));
        let unknown = g.find("Result unknown").expect("result unknown");
        assert!(
            unknown < offer,
            "an unanswered payment would be offered to be kept"
        );
        assert!(g[offer..]
            .contains("out.innerHTML = simpleProblemCard(\"Payment rejected\", m, true);"));

        // The full Send tab: sendtoaddress or sendmany refused.
        let full = &s[s
            .find(r#"document.getElementById("send-button").addEventListener("click""#)
            .expect("send button")..];
        let full = &full[..full.find("\n});").expect("end of send button")];
        let offer = full
            .find("if (holdWanted(e.message)){")
            .expect("the full mode does not offer to keep the payment");
        assert!(full[offer..].contains("mode: \"full\""));
        assert!(full[offer..]
            .contains("p.destinations.map(d => ({address: d.address, units: d.amount}))"));
        assert!(
            full[offer..].find("return;").unwrap()
                < full[offer..]
                    .find("const plain = sendProblem(e.message);")
                    .unwrap(),
            "a refusal for a full network is also shown as a refusal"
        );

        // The full review: a full network left the fee field empty, and the
        // review offers to keep the payment instead of calling the fee
        // unreadable (review of 0.6.7, C1).
        let review = &s[s
            .find(r#"document.getElementById("send-form").addEventListener("submit""#)
            .expect("the full review")..];
        let review = &review[..review.find("\n});").expect("end of the review")];
        let empty = review
            .find(
                r#"if (document.getElementById("fee-field").value.trim() === "" && feeAboveCap){"#,
            )
            .expect("an empty fee left by a full network is not offered to keep");
        assert!(empty < review.find("const fee = unitsFromQ21(").unwrap());
        assert!(review[empty..].contains("await estimateFee();\n    if (feeAboveCap){"));
        assert!(review[empty..].contains("mode: \"full\""));
        let estimate = js_function("async function estimateFee(){");
        let above = &estimate[estimate.find("if (f.above_automatic_cap){").unwrap()..];
        assert!(above.starts_with("if (f.above_automatic_cap){\n      feeAboveCap = true;"));
        assert!(above.contains("} else {\n      feeAboveCap = false;"));
        assert!(above.contains("}catch(e){\n    feeAboveCap = false;"));
    }

    /// The dialog, run as the page runs it, under `node`, with the node's
    /// answers played back: the preview is the only call before a yes; no,
    /// the close button, Escape, a click beside the dialog and leaving the
    /// screen call nothing and say nothing was sent; the yes carries
    /// `accept: true`, a request id drawn by the browser's random source and
    /// the maximum fee as digits, once however fast it is clicked; the
    /// sentence reads as the owner validated it, in French, and in Japanese.
    /// Where `node` cannot be started, says so and checks nothing more.
    #[test]
    fn the_hold_dialog_runs_as_the_holder_answers() {
        let s = script();
        let tables = {
            let a = s.find("const I18N = ").expect("tables");
            let b = s
                .find("function q21TranslateText")
                .expect("end of the engine");
            &s[a..b]
        };
        let escaping = {
            let a = s.find("const esc = ").expect("esc");
            let b = s.find("// `trunc` shortened").expect("after html");
            &s[a..b]
        };
        let mut part = format!("{tables}\nconst UNITS_PER_Q21 = 100000000n;\n{escaping}\n");
        for head in [
            "function unitsFromQ21(",
            "function q21FromUnits(",
            "function unitsOf(",
            "function chunks(",
            "function sendProblem(",
            "function simpleSendProblem(",
            "function simpleProblemCard(",
            "function simpleAmount(",
            "function simpleExact(",
            "function simpleRowAmount(",
            "function spinner(",
            "function bookKey(",
            "function bookName(",
            "function bookTwin(",
        ] {
            part.push_str(js_function(head));
            part.push('\n');
        }
        part.push_str(hold_script());
        // The full mode's estimate and review, for the review of 0.6.7: a
        // full network left the fee field empty, and the review must offer
        // to keep the payment.
        let estimate = {
            let a = s.find("let feeAboveCap = false;").expect("feeAboveCap");
            let b = a + s[a..].find("\n}\n").expect("end of estimateFee") + 2;
            &s[a..b]
        };
        let review = {
            let head =
                r#"document.getElementById("send-form").addEventListener("submit", async ev => {"#;
            let a = s.find(head).expect("the full review");
            let b = a + s[a..].find("\n});\n").expect("its end") + 4;
            &s[a..b]
        };
        part.push_str("\nlet preparedSend = null;\n");
        part.push_str(estimate);
        part.push('\n');
        part.push_str(js_function("function fullHoldKept(){"));
        part.push('\n');
        part.push_str(review);
        let harness = r#"
const calls = [];
const answers = {};
async function call(method, params){
  calls.push([method, String(params === undefined ? "" : params)]);
  const f = answers[method];
  if (!f) throw new Error("unknown method: " + method + ". Try listmethods.");
  return f(String(params));
}
let refreshed = 0;
function refresh(){ refreshed++; }
function loadBook(){ return Promise.resolve(); }
let addressBook = [];
let MODE = "simple", SCREEN = "send";
let focused = null;
let draws = 0;
const crypto = { getRandomValues(a){ draws++; a.fill(0xab); return a; } };
class MutationObserver { constructor(f){ this.f = f; } observe(){} }
function makeEl(id){
  return {
    id: id, hidden: false, disabled: false, value: "", placeholder: "", innerHTML: "", text: "",
    isConnected: true, offsetParent: {}, attrs: {}, handlers: {}, dataset: {}, style: {},
    classList: { set: new Set(), add(c){ this.set.add(c); }, remove(c){ this.set.delete(c); } },
    get textContent(){ return this.text; },
    set textContent(v){ this.text = String(v); this.innerHTML = String(v); },
    addEventListener(t, f){ (this.handlers[t] = this.handlers[t] || []).push(f); },
    setAttribute(k, v){ this.attrs[k] = String(v); },
    focus(){ focused = this; },
    querySelectorAll(){ return []; },
    closest(){ return null; },
    insertAdjacentHTML(w, h){ this.innerHTML += h; }
  };
}
const els = {};
function el(id){ return els[id] || (els[id] = makeEl(id)); }
el("hold-veil").hidden = true;
const document = {
  getElementById: el, body: makeEl("body"), documentElement: makeEl("html"), hidden: false,
  get activeElement(){ return focused; }, handlers: {},
  querySelector(){ return null; },
  querySelectorAll(){ return []; },
  addEventListener(t, f){ (this.handlers[t] = this.handlers[t] || []).push(f); }
};
const window = { addEventListener(){} };
"#;
        let run = r#"
function check(c, what){ if (!c) throw new Error(what); }
async function fire(id, type, ev){
  for (const f of el(id).handlers[type] || []) await f(ev || {target: el(id), key: "", preventDefault(){}});
}
const A = "tq21qyp3cdu7dmc6dlzq4zqgf2tz0x5l0kd8ufw5rkx7hj2a";
const B = "tq21zzp3cdu7dmc6dlzq4zqgf2tz0x5l0kd8ufw5rkx7hj9b";
const GROUPS = chunks(A, 8).join(" ");
const FULL = "the mempool is full: getting in now takes 4000 per thousand weight units, more than the 1000 the wallet pays on its own. Nothing was signed. Wait for the next blocks to make room, or give the fee yourself";
const out = el("s-send-result");
let kept = 0;
let preview = {preview: true, max_fee_suggested: {units: 12345, q21: "0.00012345"}, total: {units: 150012345, q21: "1.50012345"}, deadline_hours: 24};
let accepted = () => ({id: "h1", state: "waiting", deadline: 1, max_fee: {units: 50000000, q21: "0.50000000"}, total: {units: 200000000, q21: "2.00000000"}, set_aside: {units: 150000000, q21: "1.50000000"}});
answers.holdpayment = p => p.includes('"accept":true') ? accepted() : preview;
answers.listheldpayments = () => ({payments: [], set_aside: {units: 0, q21: "0.00000000"}});
async function offer(extra){
  out.innerHTML = "";
  await holdOffer(Object.assign({destinations: [{address: A, units: 150000000n}], priority: "fast", out: out,
    mode: "simple", refusal: FULL, title: "Payment not prepared", kept: () => { kept++; }}, extra || {}));
}
const accepts = () => calls.filter(c => c[1].includes('"accept"'));
const CANCELED = "Payment canceled. Nothing was sent or debited.";

(async () => {
  // Only the words of a full network open the dialog.
  for (const m of [FULL, "the mempool is full of payments it keeps: nothing can get in now. Nothing was signed. Wait for the next block", "  The mempool is full: x"]){
    check(holdWanted(m), "not offered for: " + m);
  }
  for (const m of ["insufficient funds: 3 requested, 1 spendable", "invalid address: bad checksum", "amount below the floor (dust)",
                   "consolidate: more coins than one transaction can spend",
                   "the available coins are already used by sends waiting for a block: wait for the next block (about two minutes), then send again",
                   "fee too low to be relayed: 1 per thousand weight units, minimum 2. Request a new estimate.", "the wallet does not answer"]){
    check(!holdWanted(m), "offered for a plain refusal: " + m);
  }

  // Opening: the preview alone, the figures of the yes, the focus on the dialog.
  focused = el("s-review");
  await offer();
  check(calls.length === 1, "calls before a yes: " + JSON.stringify(calls));
  check(calls[0][0] === "holdpayment" && calls[0][1] === '{"preview":true,"address":"' + A + '","units":150000000,"priority":"fast"}', "preview: " + calls[0][1]);
  check(el("hold-veil").hidden === false, "the dialog is not shown");
  check(focused === el("hold-dialog"), "the focus is not on the dialog");
  check(el("hold-question").textContent === "Your payment of 1.50000000 Q21 to " + GROUPS + " cannot leave right away. Do you want to keep it waiting, for 24 hours at most? It will leave on its own as soon as possible, with at most 0.00012345 Q21 in fees.", "sentence: " + el("hold-question").textContent);
  check(el("hold-fee").value === "0.00012345", "fee proposed: " + el("hold-fee").value);
  check(el("hold-yes").disabled === false, "yes is not offered");
  check(el("hold-recap").innerHTML.includes("Not in your contacts."), "a stranger is not flagged");
  check(draws === 1, "the request id is not drawn by the random source");

  // No: nothing called, nothing kept, the focus back where it was.
  await fire("hold-no", "click");
  check(calls.length === 1 && accepts().length === 0, "no called the node");
  check(el("hold-veil").hidden && hold === null, "no leaves the dialog open");
  check(out.innerHTML.includes(CANCELED), "no does not say nothing was sent: " + out.innerHTML);
  check(focused === el("s-review"), "the focus does not come back");

  // Escape, the close button, a click beside the dialog, leaving the screen.
  await offer();
  await fire("hold-dialog", "keydown", {key: "Escape", preventDefault(){}});
  check(el("hold-veil").hidden && out.innerHTML.includes(CANCELED), "Escape is not a no");
  await offer();
  await fire("hold-close", "click");
  check(el("hold-veil").hidden && out.innerHTML.includes(CANCELED), "closing is not a no");
  await offer();
  await fire("hold-veil", "click", {target: el("hold-question")});
  check(!el("hold-veil").hidden, "a click inside the dialog closed it");
  await fire("hold-veil", "click", {target: el("hold-veil")});
  check(el("hold-veil").hidden && out.innerHTML.includes(CANCELED), "a click beside is not a no");
  await offer();
  holdLeave();
  check(el("hold-veil").hidden && out.innerHTML.includes(CANCELED), "leaving is not a no");

  // Leaving while the preview is on its way: its answer opens nothing, and
  // writes nothing on the screen left (review of 0.6.7).
  let pending = offer();
  holdLeave();
  await pending;
  check(el("hold-veil").hidden && hold === null, "a late preview opened the dialog over another screen");
  check(out.innerHTML.includes("Payment not prepared") && out.innerHTML.includes("The network is busy right now") && out.innerHTML.includes("No funds have moved."), "a late preview lost the refusal: " + out.innerHTML);
  answers.holdpayment = () => { throw new Error("insufficient funds: 3 requested, 1 spendable"); };
  pending = offer();
  holdLeave();
  await pending;
  check(el("hold-veil").hidden && out.innerHTML.includes("The network is busy right now") && out.innerHTML.includes("No funds have moved."), "a late refusal lost the first one: " + out.innerHTML);
  answers.holdpayment = p => p.includes('"accept":true') ? accepted() : preview;
  // Leaving while the send itself was being checked: its ticket is stale.
  const ticket = holdRound;
  holdLeave();
  const asked = calls.length;
  await offer({round: ticket, title: "Payment rejected"});
  check(el("hold-veil").hidden && calls.length === asked, "a send begun on another screen opened the dialog");
  check(out.innerHTML.includes("Payment rejected") && out.innerHTML.includes("The network is busy right now") && out.innerHTML.includes("No funds have moved."), "a send refused after leaving left nothing written: " + out.innerHTML);
  // The full mode writes its own refusal card.
  const fullOut = el("send-result");
  fullOut.innerHTML = "";
  const ticket2 = holdRound;
  holdLeave();
  await holdOffer({destinations: [{address: A, units: 100000n}], priority: "normal", out: fullOut, mode: "full",
    refusal: FULL, title: "Payment rejected", kept: () => {}, round: ticket2});
  check(el("hold-veil").hidden && fullOut.innerHTML.includes("Payment rejected") && fullOut.innerHTML.includes(FULL) && fullOut.innerHTML.includes("No funds have moved."), "full refusal after leaving: " + fullOut.innerHTML);
  await offer({round: holdRound});
  check(!el("hold-veil").hidden, "a current send does not open the dialog");
  const under = out.innerHTML;
  const late = holdOffer({destinations: [{address: A, units: 1n}], priority: "normal", out: out, mode: "simple",
    refusal: FULL, title: "Payment rejected", kept: () => {}, round: ticket});
  await late;
  check(!el("hold-veil").hidden && out.innerHTML === under, "a stale send wrote under an open dialog");
  await fire("hold-no", "click");
  check(accepts().length === 0 && calls.every(c => c[1].startsWith('{"preview":true,')), "a call other than the preview: " + JSON.stringify(calls));

  // The language: the sentence is written again with its decimal sign, and
  // translated whole as validated.
  await offer();
  LANG = "fr";
  holdPaint();
  check(el("hold-fee").value === "0,00012345", "the fee proposed keeps the English decimal sign");
  const fr = q21Translate(el("hold-question").textContent);
  check(fr === "Votre paiement de 1,50000000 Q21 à " + GROUPS + " ne peut pas partir tout de suite. Voulez-vous le garder en attente, pendant 24 heures au plus\u00a0? Il partira tout seul dès que possible, avec 0,00012345 Q21 de frais au maximum.", "French: " + fr);
  LANG = "ja";
  holdPaint();
  const ja = q21Translate(el("hold-question").textContent);
  check(ja === GROUPS + " 宛ての 1.50000000 Q21 の支払いは、すぐには送れません。最長 24 時間、送信待ちにしておきますか? 送れるようになりしだい自動で送られます。手数料は最大 0.00012345 Q21 です。", "Japanese: " + ja);
  LANG = "en";
  holdPaint();
  await fire("hold-no", "click");

  // A contact is named in the sentence.
  addressBook = [{address: A, name: "Mum"}];
  await offer();
  check(el("hold-question").textContent.startsWith("Your payment of 1.50000000 Q21 to Mum cannot leave right away."), "the contact is not named");
  check(!el("hold-recap").innerHTML.includes("Not in your contacts."), "a contact is flagged as a stranger");
  await fire("hold-no", "click");
  addressBook = [];

  // A maximum fee under the one proposed, or unreadable: yes waits.
  await offer();
  el("hold-fee").value = "0.0001";
  await fire("hold-fee", "input");
  check(el("hold-yes").disabled && el("hold-fee-note").textContent === "The maximum fee cannot be lower than the one proposed.", "a lower fee is accepted");
  el("hold-fee").value = "abc";
  await fire("hold-fee", "input");
  check(el("hold-yes").disabled && el("hold-fee-note").textContent.startsWith("Invalid fee."), "an unreadable fee is accepted");
  await fire("hold-yes", "click");
  check(accepts().length === 0, "yes left with a fee that does not read");
  await fire("hold-no", "click");

  // Yes: the fee raised by hand, one call however fast the clicks, the
  // payment kept and the screen emptied.
  draws = 0;
  focused = el("s-review");
  await offer();
  el("hold-fee").value = "0.5";
  await fire("hold-fee", "input");
  check(!el("hold-yes").disabled, "a higher fee is refused");
  check(el("hold-question").textContent.endsWith("with at most 0.50000000 Q21 in fees."), "the sentence does not follow the fee typed");
  await Promise.all([fire("hold-yes", "click"), fire("hold-yes", "click")]);
  check(accepts().length === 1, "yes left " + accepts().length + " times");
  const rid = "ab".repeat(16);
  check(draws === 1, "the request id is not drawn by the random source");
  check(accepts()[0][1] === '{"address":"' + A + '","units":150000000,"priority":"fast","max_fee":50000000,"request_id":"' + rid + '","accept":true}', "accept: " + accepts()[0][1]);
  check(el("hold-veil").hidden, "the dialog stays after a yes");
  check(out.innerHTML.includes("Your payment is kept waiting; it will leave as soon as possible. Leave the wallet open."), "kept: " + out.innerHTML);
  check(out.innerHTML.includes('data-held-cancel="h1"') && out.innerHTML.includes("Cancel this payment"), "no way to cancel");
  check(kept === 1, "the screen is not emptied");
  check(focused === out, "the focus is not on the message");
  check(calls.some(c => c[0] === "listheldpayments"), "the list is not read again");

  // A yes without answer: the dialog stays, and no no longer claims nothing was kept.
  accepted = () => { throw new Error("the wallet does not answer"); };
  await offer();
  await fire("hold-yes", "click");
  check(!el("hold-veil").hidden && el("hold-error").innerHTML.includes("The wallet did not answer."), "an unanswered yes is not said");
  await fire("hold-no", "click");
  check(out.innerHTML.includes("Result unknown") && !out.innerHTML.includes(CANCELED), "no after an unanswered yes: " + out.innerHTML);

  // A yes refused: said in the dialog; no then says nothing was kept.
  accepted = () => { throw new Error("insufficient funds: 3 requested, 1 spendable"); };
  await offer();
  await fire("hold-yes", "click");
  check(!el("hold-veil").hidden && el("hold-error").innerHTML.includes("Your balance is too low for this amount and the fee."), "a refused yes is not said");
  await fire("hold-no", "click");
  check(out.innerHTML.includes(CANCELED), "no after a refused yes");

  // Several recipients: the list goes to the node, as sendmany sends it.
  calls.length = 0;
  await offer({destinations: [{address: A, units: 100000n}, {address: B, units: 200000n}], priority: "normal", mode: "full"});
  check(calls[0][1] === '{"preview":true,"destinations":[{"address":"' + A + '","units":100000},{"address":"' + B + '","units":200000}],"priority":"normal"}', "several: " + calls[0][1]);
  check(el("hold-question").textContent.startsWith("Your payment of 0.00300000 Q21 to " + GROUPS + ", " + chunks(B, 8).join(" ") + " cannot"), "several: " + el("hold-question").textContent);
  await fire("hold-no", "click");

  // A preview refused: a refusal, no dialog. A node without the method, or
  // with another time limit: the first refusal, no dialog.
  answers.holdpayment = () => { throw new Error("insufficient funds: 3 requested, 1 spendable"); };
  await offer();
  check(el("hold-veil").hidden && out.innerHTML.includes("Your balance is too low for this amount and the fee.") && out.innerHTML.includes("No funds have moved."), "preview refused: " + out.innerHTML);
  delete answers.holdpayment;
  await offer();
  check(el("hold-veil").hidden && out.innerHTML.includes("The network is busy right now"), "no method: " + out.innerHTML);
  answers.holdpayment = () => Object.assign({}, preview, {deadline_hours: 48});
  await offer();
  check(el("hold-veil").hidden && out.innerHTML.includes("The network is busy right now"), "another time limit: " + out.innerHTML);

  // The list: every state in its words, a cancel for a waiting one only, the
  // explorer for a sent one whose reference reads.
  const tx = "0123456789abcdef".repeat(4);
  heldAt = Date.now();
  heldList = [
    {id: "w1", state: "waiting", destinations: [{address: A, units: 150000000}], max_fee: {units: 12345}, seconds_left: 3 * 3600 + 125},
    {id: "d1", state: "departing", destinations: [{address: A, units: 1}], max_fee: {units: 1}, seconds_left: 10},
    {id: "s1", state: "sent", destinations: [{address: A, units: 1}], max_fee: {units: 1}, txid: tx},
    {id: "s2", state: "sent", destinations: [{address: A, units: 1}], max_fee: {units: 1}, txid: "<b>x</b>"},
    {id: "c1", state: "canceled", destinations: [{address: A, units: 1}], max_fee: {units: 1}},
    {id: "e1", state: "expired", destinations: [{address: A, units: 1}], max_fee: {units: 1}},
    {id: 7, state: "waiting", destinations: [{address: B, units: 1}], max_fee: {units: 1}, seconds_left: 59}
  ];
  paintHeld(true);
  const list = el("s-held-list").innerHTML;
  for (const z of ["s-held", "held-send", "held-activity"]) check(!el(z).hidden, "list hidden: " + z);
  check(el("held-send-list").innerHTML === list && el("held-activity-list").innerHTML === list, "the modes show different lists");
  check((list.match(/data-held-cancel=/g) || []).length === 2 && list.includes('data-held-cancel="w1"') && list.includes('data-held-cancel="7"'), "cancel buttons: " + list);
  check(list.includes("3 h 3 min left") && list.includes("1 min left"), "time left: " + list);
  check(list.includes("Leaving now") && list.includes("It is leaving right now and can no longer be canceled."), "departing");
  check((list.match(/href="\/#\/tx\//g) || []).length === 1 && list.includes('href="/#/tx/' + tx + '"'), "explorer links: " + list);
  check((list.match(/Your payment has left\./g) || []).length === 2, "sent");
  check(list.includes(CANCELED) && list.includes("Your payment could not leave in 24 hours. Nothing was sent or debited."), "finished");
  check(list.includes("1.50000000 Q21") && list.includes("<span>Maximum fee</span> <span>0.00012345 Q21</span>"), "figures: " + list);
  check(!list.includes("<b>x</b>"), "a reference entered unescaped");
  heldList = [];
  paintHeld(true);
  check(el("s-held").hidden && el("held-send").hidden && el("held-activity").hidden, "an empty list is shown");

  // Cancel: the id goes back as it came, string or number.
  calls.length = 0;
  answers.cancelheldpayment = () => ({id: "w1", state: "canceled"});
  const button = t => ({dataset: {heldCancel: t}, disabled: false, closest(){ return null; }});
  for (const f of document.handlers.click) await f({target: {closest(){ return button("w1"); }}});
  for (const f of document.handlers.click) await f({target: {closest(){ return button("7"); }}});
  check(calls.some(c => c[0] === "cancelheldpayment" && c[1] === '{"id":"w1"}'), "cancel: " + JSON.stringify(calls));
  check(calls.some(c => c[0] === "cancelheldpayment" && c[1] === '{"id":7}'), "cancel by number: " + JSON.stringify(calls));
  check(calls.filter(c => c[0] === "listheldpayments").length === 2, "the list is not read again after a cancel");

  // The store of held payments could not be read: said in the page's words,
  // in the three places, even with an empty list; the node's words never.
  answers.listheldpayments = () => ({payments: [], set_aside: {units: 0, q21: "0.00000000"}, store_problem: "held.dat: checksum mismatch, kept aside as held.dat.unreadable"});
  await heldRefresh(true);
  for (const z of ["s-held", "held-send", "held-activity"]) check(!el(z).hidden, "store problem hidden in " + z);
  const stored = el("held-activity-list").innerHTML;
  check(stored.includes("The list of payments kept waiting could not be read: none of them will leave. Look at your history before sending again.") && !stored.includes("checksum"), "store problem: " + stored);
  answers.listheldpayments = () => ({payments: [], set_aside: {units: 0, q21: "0.00000000"}});
  await heldRefresh(true);
  check(el("s-held").hidden && !el("s-held-list").innerHTML.includes("could not be read"), "the store problem stays once gone");

  // The full mode: a full network left the fee field empty; the review asks
  // the fee again, then offers to keep the payment (review of 0.6.7).
  const sendOut = el("send-result");
  el("address-field").value = A;
  el("amount-field").value = "0.1";
  el("inputs-field").value = "2";
  el("priority-field").value = "fast";
  el("fee-field").value = "0.00000500";
  answers.estimatefee = () => ({above_automatic_cap: true, required_fee: null, suggested_fee: {units: 120000, q21: "0.00120000"}});
  answers.getbalance = () => ({spendable: {units: 100000000, q21: "1.00000000"}, held: {units: 0, q21: "0.00000000"}});
  answers.holdpayment = p => p.includes('"accept":true') ? accepted() : preview;
  await estimateFee();
  check(el("fee-field").value === "" && feeAboveCap, "the estimate above the cap does not empty the field");
  calls.length = 0;
  sendOut.innerHTML = "";
  const review = async () => { for (const f of el("send-form").handlers.submit) await f({preventDefault(){}}); };
  await review();
  check(!el("hold-veil").hidden, "the full review does not offer to keep the payment: " + sendOut.innerHTML);
  check(calls.map(c => c[0]).join() === "estimatefee,getbalance,holdpayment", "full review calls: " + JSON.stringify(calls));
  check(calls[2][1] === '{"preview":true,"address":"' + A + '","units":10000000,"priority":"fast"}', "full preview: " + calls[2][1]);
  check(hold.mode === "full" && hold.out === sendOut, "the full review opened the dialog for another screen");
  await fire("hold-no", "click");
  check(sendOut.innerHTML.includes(CANCELED), "no in the full mode");
  // The network no longer full at the review: the fee comes back, the usual review.
  await estimateFee();
  answers.estimatefee = () => ({above_automatic_cap: false, required_fee: null, suggested_fee: {units: 12345, q21: "0.00012345"}});
  calls.length = 0;
  el("confirmation").hidden = true;
  await review();
  check(el("fee-field").value === "0.00012345" && !feeAboveCap && el("hold-veil").hidden, "a network no longer full still offers to keep");
  check(!el("confirmation").hidden && !calls.some(c => c[0] === "holdpayment"), "the usual review is not shown");
  // An empty field without a full network stays an unreadable fee.
  el("fee-field").value = "";
  sendOut.innerHTML = "";
  calls.length = 0;
  await review();
  check(sendOut.innerHTML.includes("Invalid fee.") && !calls.some(c => c[0] === "holdpayment"), "an empty fee offered to keep: " + sendOut.innerHTML);
  // Funds too low: a refusal, no dialog.
  answers.estimatefee = () => ({above_automatic_cap: true, required_fee: null, suggested_fee: {units: 120000, q21: "0.00120000"}});
  answers.getbalance = () => ({spendable: {units: 5000000, q21: "0.05000000"}, held: {units: 0, q21: "0.00000000"}});
  await estimateFee();
  calls.length = 0;
  await review();
  check(el("hold-veil").hidden && sendOut.innerHTML.includes("Insufficient funds: 0.10000000 Q21 requested, 0.05000000 Q21 spendable.") && !calls.some(c => c[0] === "holdpayment"), "funds: " + sendOut.innerHTML);

  // The balance: what is set aside, apart, and nothing from a node that does not say.
  check(heldOf({held: {units: 25000000, q21: "0.25000000"}}) === 25000000n && heldOf({spendable: {units: 1}}) === 0n, "set aside");
  heldUnits = 25000000n;
  paintHeldBalance();
  check(!el("s-held-line").hidden && el("s-held-v").textContent === "0.25" && el("balance-held-v").textContent === "0.25000000", "balance line");
  heldUnits = 0n;
  paintHeldBalance();
  check(el("s-held-line").hidden && el("balance-held").hidden, "a balance line for nothing");
  console.log("hold dialog ok");
})().catch(e => { console.log("FAILED: " + e.message); process.exit(1); });
"#;
        let path = std::env::temp_dir().join(format!("q21-hold-dialog-{}.js", std::process::id()));
        std::fs::write(&path, format!("{harness}\n{part}\n{run}")).unwrap();
        let run = std::process::Command::new("node").arg(&path).output();
        let _ = std::fs::remove_file(&path);
        let Ok(run) = run else {
            eprintln!("node cannot be started: the hold dialog was not run");
            return;
        };
        let said = String::from_utf8_lossy(&run.stdout).to_string()
            + &String::from_utf8_lossy(&run.stderr);
        assert!(
            run.status.success() && said.contains("hold dialog ok"),
            "{said}"
        );
    }

    /// The dialog says no by itself: nothing in the ways of saying no calls
    /// the node, the only call before a yes is the preview, and only the yes
    /// carries `accept`. Checked on the text too, for a machine without
    /// `node`.
    #[test]
    fn nothing_is_kept_before_the_yes() {
        let no = js_function("function holdNo(){");
        assert!(!no.contains("call("), "saying no calls the node: {no}");
        assert!(no.contains("Payment canceled. Nothing was sent or debited."));
        let offer = js_function("async function holdOffer(o){");
        assert_eq!(offer.matches("call(").count(), 1, "{offer}");
        assert!(offer.contains(r#"call("holdpayment", '{"preview":true,' + holdTarget(h) + '}')"#));
        assert!(!offer.contains("accept"), "the dialog accepts on opening");
        let h = hold_script();
        assert_eq!(h.matches(r#""accept":true"#).count(), 1);
        let yes = &h[h
            .find(r#"document.getElementById("hold-yes").addEventListener("click""#)
            .expect("the yes")..];
        let yes = &yes[..yes.find("\n});").expect("end of the yes")];
        assert!(yes.contains(
            r#"r = await call("holdpayment", '{' + holdTarget(h) + ',"max_fee":' + h.fee.toString() +
                   ',"request_id":"' + h.requestId + '","accept":true}');"#
        ));
        assert!(yes.contains("if (!h || holdBusy || !h.valid) return;\n  holdBusy = true;"));
        let id = js_function("function holdRequestId(){");
        assert!(id.contains("crypto.getRandomValues(b);"));
        assert!(!id.contains("Math.random"));
        // The id is drawn once, when the dialog opens, never per click.
        assert_eq!(h.matches("holdRequestId();").count(), 1);
        assert!(offer.contains("h.requestId = holdRequestId();"));
        // Closing is no.
        assert!(h.contains(r#"for (const id of ["hold-no", "hold-close"]) document.getElementById(id).addEventListener("click", holdNo);"#));
        assert!(h.contains("if (ev.key === \"Escape\"){\n    ev.preventDefault();\n    holdNo();"));
        assert!(h.contains(r#"if (ev.target === document.getElementById("hold-veil")) holdNo();"#));
        // Nothing is stored in the browser for this.
        for forbidden in ["Storage", "storage(", "cookie"] {
            assert!(
                !h.contains(forbidden),
                "the dialog stores something: {forbidden}"
            );
        }
        // Amounts as integers, never through a float.
        for forbidden in ["parseFloat", "toFixed", "Number(d.", "Number(h."] {
            assert!(!h.contains(forbidden), "money through a float: {forbidden}");
        }
        assert!(
            js_function("function holdTarget(h){").contains("',\"units\":' + d.units.toString()")
        );
    }

    /// One dialog for both modes, over everything else, accessible: a dialog
    /// role, modal, named by its title, the focus on it and back after, the
    /// focus kept inside, buttons at least 44 pixels high, and leaving the
    /// screen while it is open counts as no.
    #[test]
    fn the_hold_dialog_is_one_accessible_dialog_for_both_modes() {
        let head = r#"<div class="hold-box" id="hold-dialog" role="dialog" aria-modal="true" aria-labelledby="hold-title" aria-describedby="hold-question" tabindex="-1">"#;
        assert_eq!(PAGE.matches(head).count(), 1);
        // Outside the simple mode and the views, so that both modes show it.
        let at = PAGE.find(head).unwrap();
        assert!(at < PAGE.find(r#"<section id="simple""#).unwrap());
        assert!(
            at > PAGE
                .find(r#"<div id="verify-panel" hidden></div>"#)
                .unwrap()
        );
        assert!(PAGE.contains(r#"<h3 class="hold-title" id="hold-title">The network is full</h3>"#));
        assert!(PAGE.contains(
            r#"<button type="button" class="s-ghost" id="hold-no">No, I cancel</button>"#
        ));
        assert!(PAGE.contains(
            r#"<button type="button" class="s-go" id="hold-yes">Yes, I accept</button>"#
        ));
        assert!(PAGE.contains(
            r#"<button type="button" class="hold-x" id="hold-close" aria-label="Close">"#
        ));
        // 2.9rem and 2.75rem: 46 and 44 pixels.
        assert!(
            PAGE.contains(".hold-buttons button{flex:1 1 12rem;min-height:2.9rem;margin-top:0}")
        );
        assert!(PAGE.contains("width:2.75rem;height:2.75rem;"));
        // The answers stay in view when the dialog is taller than the screen.
        assert!(PAGE.contains(
            ".hold-buttons{display:flex;flex-wrap:wrap;gap:.6rem;position:sticky;bottom:0;"
        ));
        assert!(PAGE.contains(".hold-veil{position:fixed;inset:0;z-index:60;"));
        // The bar stays above the veil, so that the language can change
        // while the dialog is open; the veil starts under it.
        assert!(PAGE.contains("body.hold-open header{z-index:61}"));
        assert!(
            js_function("async function holdOffer(o){").contains("holdPaint();\n  holdPlace();")
        );
        let offer = js_function("async function holdOffer(o){");
        assert!(offer.contains("opener: o.opener || document.activeElement"));
        assert!(offer
            .trim_end()
            .ends_with("document.getElementById(\"hold-dialog\").focus();\n}"));
        assert!(js_function("function holdNo(){").contains("holdFocusBack(h, false);"));
        assert!(hold_script().contains("holdFocusBack(h, true);"));
        assert!(hold_script().contains("// The focus stays in the dialog while it is open."));
        let leave = js_function("function holdLeave(){");
        assert!(
            leave.contains("holdRound++;"),
            "leaving does not drop a preview on its way"
        );
        assert!(
            offer.contains("if (o.round !== undefined && o.round !== holdRound) return stale();")
        );
        assert!(offer.contains("if (!hold) o.out.innerHTML = holdRefusal(h, String(o.refusal));"));
        assert!(offer.contains("const round = ++holdRound;"));
        assert_eq!(
            offer
                .matches("if (round !== holdRound) return stale();")
                .count(),
            2
        );
        assert_eq!(script().matches("round: ticket").count(), 4);
        for head in [
            "function show(name){",
            "function showSimple(name){",
            "function setMode(m){",
        ] {
            let f = js_function(head);
            assert!(
                f.contains(&format!("{head}\n  holdLeave();")),
                "leaving through {head} does not count as no"
            );
        }
        let s = script();
        assert_eq!(s.matches("mode: \"simple\"").count(), 2);
        assert_eq!(s.matches("mode: \"full\"").count(), 2);
    }

    /// The list "Waiting to leave": on the simple Home and in the full Send
    /// and Activity tabs, apart from the payments already sent that wait for
    /// their block; read with the page's own refresh, only while in view;
    /// a cancel for a waiting payment only.
    #[test]
    fn payments_waiting_to_leave_are_listed_and_can_be_canceled() {
        assert!(PAGE.contains(
            "<div class=\"s-recent\" id=\"s-held\" hidden>\n      <div class=\"s-recent-head\"><h3>Waiting to leave</h3></div>\n      <div id=\"s-held-list\"></div>"
        ));
        for zone in ["held-send", "held-activity"] {
            assert!(
                PAGE.contains(&format!(
                    "<div id=\"{zone}\" hidden>\n    <h2>Waiting to leave</h2>\n    <div class=\"card\" id=\"{zone}-list\"></div>"
                )),
                "no list in {zone}"
            );
        }
        // In the Activity tab, above the history and its pending payments.
        assert!(
            PAGE.find(r#"<div id="held-activity" hidden>"#)
                < PAGE.find(r#"<tbody id="movements">"#)
        );
        let h = hold_script();
        assert!(h.contains(r#"const r = await call("listheldpayments");"#));
        assert!(h.contains(r#"await call("cancelheldpayment", '{"id":' + heldIdJson(t) + '}');"#));
        assert!(!h.contains("setInterval"), "a new timer");
        let read = js_function("async function heldRefresh(force){");
        assert!(read.contains("if (document.hidden || !heldInView() || heldLoading) return;"));
        let refresh = js_function("async function refresh(){");
        assert!(
            refresh.contains("heldRefresh(false);"),
            "the list is not read with the refresh"
        );
        let states = js_function("function heldStateMarkup(p){");
        let waiting = &states[states.find("if (state === \"waiting\"){").unwrap()
            ..states.find("if (state === \"departing\"){").unwrap()];
        assert!(waiting.contains("data-held-cancel"));
        assert_eq!(
            states.matches("data-held-cancel").count(),
            1,
            "a cancel for a payment that is not waiting"
        );
        assert!(states.contains(r#"/^[0-9a-f]{64}$/.test(String(p.txid))"#));
        assert!(states.contains(r#"href="/#/tx/${esc(p.txid)}" target="_blank" rel="noopener""#));
        // A store the node could not read: the page's own sentence, never the
        // node's English words (review of 0.6.7, M4).
        assert!(read.contains(r#"heldStoreProblem = !!(r && typeof r.store_problem === "string" && r.store_problem.trim() !== "");"#));
        let paint = js_function("function paintHeld(force){");
        assert!(paint.contains("The list of payments kept waiting could not be read: none of them will leave. Look at your history before sending again."));
        assert!(
            paint.contains("document.getElementById(zone).hidden = !rows && !heldStoreProblem;")
        );
        assert!(
            !h.contains("esc(r.store_problem") && !h.contains("store_problem)"),
            "the node's words are shown"
        );
        // An id goes back to the node only if it reads as one.
        assert!(
            js_function("function heldIdText(id){").contains("/^[0-9A-Za-z_-]{1,64}$/.test(id)")
        );
    }

    /// What is set aside shows apart under the balance, in both modes, read
    /// from `getbalance` and nothing for a node that does not say.
    #[test]
    fn the_balance_shows_apart_what_waits_to_leave() {
        assert!(PAGE.contains(r#"<div class="s-sub" id="s-held-line" hidden><span>including</span> <span id="s-held-v"></span> <span>Q21 waiting to leave</span></div>"#));
        assert!(PAGE.contains(r#"<div class="n" id="balance-held" hidden><span>including</span> <span id="balance-held-v"></span> <span>Q21 waiting to leave</span></div>"#));
        assert!(js_function("async function refresh(){")
            .contains("heldUnits = heldOf(balance);\n    paintHeldBalance();"));
        assert!(js_function("function paintSimpleBalance(b){")
            .contains("heldUnits = heldOf(b);\n  paintHeldBalance();"));
        let offer = js_function("async function holdOffer(");
        assert!(
            offer.contains("({address: String(read[i].address), units: d.units}));"),
            "the dialog shows the address as typed, not as the node read it"
        );
        let sendable = js_function("function sendableOf(b){");
        assert!(sendable.contains("const left = unitsOf(b.spendable) - heldOf(b);"));
        assert!(sendable.contains("return left > 0n ? left : 0n;"));
        let s = script();
        assert!(
            s.contains("sAvail = sendableOf(b);"),
            "Available counts what is set aside"
        );
        assert_eq!(
            s.matches(r#"spendable = sendableOf(await call("getbalance"));"#)
                .count(),
            2,
            "a send check counts what is set aside"
        );
        let of = js_function("function heldOf(b){");
        assert!(
            of.contains("(b && b.held !== undefined && b.held !== null) ? unitsOf(b.held) : 0n")
        );
        let paint = js_function("function paintHeldBalance(){");
        assert!(paint.contains(r#"document.getElementById("s-held-line").hidden = !some;"#));
        assert!(paint.contains(r#"document.getElementById("balance-held").hidden = !some;"#));
    }

    /// Every text of the payments kept waiting reads in French and in
    /// Japanese; the French validated by the owner is the one written; the
    /// sentence with figures is translated whole by a pattern that comes
    /// first, so that no generic pattern placed before it can take it.
    #[test]
    fn every_hold_text_is_translated_as_validated() {
        let fr = table("I18N", "fr");
        let ja = table("I18N", "ja");
        for (en, french) in [
            ("The network is full", "Le réseau est plein"),
            ("Yes, I accept", "Oui, j'accepte"),
            ("No, I cancel", "Non, j'annule"),
            (
                "Your payment is kept waiting; it will leave as soon as possible. Leave the wallet open.",
                "Votre paiement est gardé en attente, il partira dès que possible. Laissez le portefeuille ouvert.",
            ),
            ("Cancel this payment", "Annuler ce paiement"),
            (
                "Payment canceled. Nothing was sent or debited.",
                "Paiement annulé. Rien n'a été envoyé ni débité.",
            ),
            (
                "Your payment could not leave in 24 hours. Nothing was sent or debited.",
                "Votre paiement n'a pas pu partir en 24 heures. Rien n'a été envoyé ni débité.",
            ),
            ("Waiting to leave", "En attente d'envoi"),
        ] {
            assert_eq!(fr.get(en).map(String::as_str), Some(french), "validated French for {en:?}");
            assert!(ja.contains_key(en), "no Japanese for {en:?}");
        }
        // Every text node of the dialog, of the lists and of the balance
        // lines, and of what the section writes.
        let start = PAGE.find(r#"<div class="hold-veil""#).unwrap();
        let end = start + PAGE[start..].find("\n</div>\n").unwrap();
        let mut texts = text_nodes(&PAGE[start..end]);
        for zone in [
            r#"<div class="s-recent" id="s-held""#,
            r#"<div id="held-send""#,
            r#"<div id="held-activity""#,
            r#"<div class="s-sub" id="s-held-line""#,
            r#"<div class="n" id="balance-held""#,
        ] {
            let a = PAGE.find(zone).unwrap();
            let b = a + PAGE[a..].find("</div>\n").unwrap();
            texts.extend(text_nodes(&PAGE[a..b]));
        }
        let h = hold_script();
        let mut i = 0;
        while let Some(a) = h[i..].find('`') {
            let a = i + a + 1;
            let b = a + h[a..].find('`').expect("closed template");
            texts.extend(text_nodes(&h[a..b]));
            i = b + 1;
        }
        for t in [
            "The maximum fee cannot be lower than the one proposed.",
            "Invalid fee. Expected a number in Q21, with at most eight decimal places.",
        ] {
            assert!(h.contains(&format!("\"{t}\"")), "{t}");
            texts.push(t.to_string());
        }
        let missing: Vec<&String> = texts
            .iter()
            .filter(|t| !(fr.contains_key(*t) && ja.contains_key(*t)))
            .collect();
        assert!(
            missing.is_empty(),
            "texts without French or Japanese: {missing:#?}"
        );
        assert!(texts.len() > 25, "only {} texts found", texts.len());

        // The sentence and the time left: patterns of both languages, the
        // sentence first of all.
        let s = script();
        let sentence = r"[/^Your payment of ([\d.,]+) Q21 to (.+) cannot leave right away\. Do you want to keep it waiting, for 24 hours at most\? It will leave on its own as soon as possible, with at most ([\d.,]+) Q21 in fees\.$/, ";
        for lang in ["fr", "ja"] {
            let head = format!("  \"{lang}\": [\n    ");
            let at = s
                .find(&head)
                .unwrap_or_else(|| panic!("no {lang} patterns"))
                + head.len();
            assert!(
                s[at..].starts_with(sentence),
                "{lang}: the sentence is not the first pattern"
            );
        }
        assert!(s.contains(&format!(
            "{sentence}\"Votre paiement de $1 Q21 à $2 ne peut pas partir tout de suite. Voulez-vous le garder en attente, pendant 24 heures au plus\\u00a0? Il partira tout seul dès que possible, avec $3 Q21 de frais au maximum.\"]"
        )));
        for tail in [r"[/^(\d+) h (\d+) min left$/, ", r"[/^(\d+) min left$/, "] {
            assert_eq!(s.matches(tail).count(), 2, "{tail}");
        }
        // The page writes the sentence the pattern reads.
        let write = js_function("function holdSentence(h){");
        assert!(write.contains("\"Your payment of \" + simpleExact(h.sum) + \" Q21 to \""));
        assert!(write.contains(
            "\" cannot leave right away. Do you want to keep it waiting, for 24 hours at most? \""
        ));
        assert!(write.contains("\"It will leave on its own as soon as possible, with at most \" + simpleExact(h.fee) + \" Q21 in fees.\""));
        let left = js_function("function heldLeft(p){");
        assert!(left.contains(
            "Math.floor(m / 60) + \" h \" + (m % 60) + \" min left\" : m + \" min left\""
        ));
    }
}
