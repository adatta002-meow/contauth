// Cadence Guard — CSE400C capstone report generator (EWU template conformant)
// Usage: node build.js [pages.json]   (pages.json gives page numbers for TOC/lists; pass 1 runs without it)
const fs = require('fs');
const d = require('docx');
const {
  Document, Packer, Paragraph, TextRun, ImageRun, Table, TableRow, TableCell, AlignmentType, HeadingLevel,
  WidthType, BorderStyle, ShadingType, PageBreak, Footer, PageNumber, NumberFormat, LevelFormat,
  PositionalTab, PositionalTabAlignment, PositionalTabLeader, PositionalTabRelativeTo, VerticalAlign,
  Math: OMath, MathRun, MathFraction, MathSubScript, MathSuperScript, MathSubSuperScript, MathSum, SectionType, HighlightColor,
  TabStopType,
} = d;

const PAGES = process.argv[2] && fs.existsSync(process.argv[2]) ? JSON.parse(fs.readFileSync(process.argv[2])) : {};
const FONT = 'Times New Roman';
const BODY = 24; // 12 pt
const W = 9354;  // content width (DXA): A4 11906 - 2.0 cm - 2.5 cm
const FIG = '/home/claude/rpt/fig/';

// ---------------------------------------------------------------- references (IEEE)
const REF = {
  monrose: 'F. Monrose and A. D. Rubin, “Keystroke dynamics as a biometric for authentication,” <i>Future Generation Computer Systems</i>, vol. 16, no. 4, pp. 351–359, 2000.',
  stylios: 'I. Stylios, S. Kokolakis, O. Thanou, and S. Chatzis, “Behavioral biometrics & continuous user authentication on mobile devices: A survey,” <i>Information Fusion</i>, vol. 66, pp. 76–99, 2021, doi: 10.1016/j.inffus.2020.08.021.',
  nist207: 'S. Rose, O. Borchert, S. Mitchell, and S. Connelly, “Zero trust architecture,” National Institute of Standards and Technology, Gaithersburg, MD, USA, NIST SP 800-207, Aug. 2020, doi: 10.6028/NIST.SP.800-207.',
  nist63b: 'P. A. Grassi <i>et al.</i>, “Digital identity guidelines: Authentication and lifecycle management,” National Institute of Standards and Technology, Gaithersburg, MD, USA, NIST SP 800-63B, Jun. 2017, doi: 10.6028/NIST.SP.800-63b.',
  gunetti: 'D. Gunetti and C. Picardi, “Keystroke analysis of free text,” <i>ACM Transactions on Information and System Security</i>, vol. 8, no. 3, pp. 312–347, 2005.',
  killourhy: 'K. S. Killourhy and R. A. Maxion, “Comparing anomaly-detection algorithms for keystroke dynamics,” in <i>Proc. IEEE/IFIP Int. Conf. Dependable Systems and Networks (DSN)</i>, 2009, pp. 125–134, doi: 10.1109/DSN.2009.5270346.',
  dhakal: 'V. Dhakal, A. M. Feit, P. O. Kristensson, and A. Oulasvirta, “Observations on typing from 136 million keystrokes,” in <i>Proc. ACM CHI Conf. Human Factors in Computing Systems</i>, Montréal, QC, Canada, 2018, Paper 646, doi: 10.1145/3173574.3174220.',
  typenet: 'A. Acien, A. Morales, J. V. Monaco, R. Vera-Rodriguez, and J. Fierrez, “TypeNet: Deep learning keystroke biometrics,” <i>IEEE Transactions on Biometrics, Behavior, and Identity Science</i>, vol. 4, no. 1, pp. 57–70, 2022.',
  sun16: 'Y. Sun, H. Ceker, and S. Upadhyaya, “Shared keystroke dataset for continuous authentication,” in <i>Proc. IEEE Int. Workshop on Information Forensics and Security (WIFS)</i>, Abu Dhabi, UAE, 2016, pp. 1–6.',
  ahmed: 'A. A. E. Ahmed and I. Traore, “A new biometric technology based on mouse dynamics,” <i>IEEE Transactions on Dependable and Secure Computing</i>, vol. 4, no. 3, pp. 165–179, 2007, doi: 10.1109/TDSC.2007.70207.',
  shen: 'C. Shen, Z. Cai, X. Guan, Y. Du, and R. A. Maxion, “User authentication through mouse dynamics,” <i>IEEE Transactions on Information Forensics and Security</i>, vol. 8, no. 1, pp. 16–30, 2013, doi: 10.1109/TIFS.2012.2223677.',
  zheng11: 'N. Zheng, A. Paloski, and H. Wang, “An efficient user verification system via mouse movements,” in <i>Proc. 18th ACM Conf. Computer and Communications Security (CCS)</i>, Chicago, IL, USA, 2011, pp. 139–150, doi: 10.1145/2046707.2046725.',
  antal19: 'M. Antal and E. Egyed-Zsigmond, “Intrusion detection using mouse dynamics,” <i>IET Biometrics</i>, vol. 8, no. 5, pp. 285–294, 2019, doi: 10.1049/iet-bmt.2018.5126.',
  chong: 'P. Chong, Y. Elovici, and A. Binder, “User authentication based on mouse dynamics using deep neural networks: A comprehensive study,” <i>IEEE Transactions on Information Forensics and Security</i>, vol. 15, pp. 1086–1101, 2020.',
  mondal15: 'S. Mondal and P. Bours, “A computational approach to the continuous authentication biometric system,” <i>Information Sciences</i>, vol. 304, pp. 28–53, 2015, doi: 10.1016/j.ins.2014.12.045.',
  mondal17: 'S. Mondal and P. Bours, “A study on continuous authentication using a combination of keystroke and mouse biometrics,” <i>Neurocomputing</i>, vol. 230, pp. 1–22, 2017.',
  isoforest: 'F. T. Liu, K. M. Ting, and Z.-H. Zhou, “Isolation forest,” in <i>Proc. 8th IEEE Int. Conf. Data Mining (ICDM)</i>, Pisa, Italy, 2008, pp. 413–422, doi: 10.1109/ICDM.2008.17.',
  lof: 'M. M. Breunig, H.-P. Kriegel, R. T. Ng, and J. Sander, “LOF: Identifying density-based local outliers,” in <i>Proc. ACM SIGMOD Int. Conf. Management of Data</i>, Dallas, TX, USA, 2000, pp. 93–104, doi: 10.1145/342009.335388.',
  kiranyaz: 'S. Kiranyaz, O. Avci, O. Abdeljaber, T. Ince, M. Gabbouj, and D. J. Inman, “1D convolutional neural networks and applications: A survey,” <i>Mechanical Systems and Signal Processing</i>, vol. 151, Art. no. 107398, 2021.',
  cho: 'K. Cho <i>et al.</i>, “Learning phrase representations using RNN encoder–decoder for statistical machine translation,” in <i>Proc. Conf. Empirical Methods in Natural Language Processing (EMNLP)</i>, Doha, Qatar, 2014, pp. 1724–1734, doi: 10.3115/v1/D14-1179.',
  schuster: 'M. Schuster and K. K. Paliwal, “Bidirectional recurrent neural networks,” <i>IEEE Transactions on Signal Processing</i>, vol. 45, no. 11, pp. 2673–2681, 1997, doi: 10.1109/78.650093.',
  chen20: 'T. Chen, S. Kornblith, M. Norouzi, and G. Hinton, “A simple framework for contrastive learning of visual representations,” in <i>Proc. 37th Int. Conf. Machine Learning (ICML)</i>, PMLR, vol. 119, 2020, pp. 1597–1607.',
  khosla: 'P. Khosla <i>et al.</i>, “Supervised contrastive learning,” in <i>Advances in Neural Information Processing Systems (NeurIPS)</i>, vol. 33, 2020, pp. 18661–18673.',
  roberts: 'S. W. Roberts, “Control chart tests based on geometric moving averages,” <i>Technometrics</i>, vol. 1, no. 3, pp. 239–250, 1959, doi: 10.2307/1266443.',
  noise: 'T. Perrin, “The Noise Protocol Framework,” revision 34, Jul. 2018. [Online]. Available: https://noiseprotocol.org/noise_rev34.html',
  sqlcipher: 'Zetetic LLC, “SQLCipher design.” [Online]. Available: https://www.zetetic.net/sqlcipher/design/',
  ms_kbd: 'Microsoft, “KBDLLHOOKSTRUCT structure (winuser.h),” Win32 API documentation. [Online]. Available: https://learn.microsoft.com/windows/win32/api/winuser/ns-winuser-kbdllhookstruct',
  ms_llproc: 'Microsoft, “LowLevelKeyboardProc callback function,” Win32 API documentation. [Online]. Available: https://learn.microsoft.com/windows/win32/winmsg/lowlevelkeyboardproc',
  ms_uia: 'Microsoft, “IUIAutomationElement::get_CurrentIsPassword,” UI Automation documentation. [Online]. Available: https://learn.microsoft.com/windows/win32/api/uiautomationclient/nf-uiautomationclient-iuiautomationelement-get_currentispassword',
  apple_cg: 'Apple Inc., “Quartz Event Services,” Core Graphics documentation. [Online]. Available: https://developer.apple.com/documentation/coregraphics/quartz-event-services',
  ms_lockout: 'Microsoft, “Interactive logon: Machine account lockout threshold,” Windows security policy settings. [Online]. Available: https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/interactive-logon-machine-account-lockout-threshold',
  iso19795: 'Information Technology — Biometric Performance Testing and Reporting — Part 1: Principles and Framework, ISO/IEC 19795-1:2021, International Organization for Standardization, Geneva, Switzerland, 2021.',
  iso24745: 'Information Security, Cybersecurity and Privacy Protection — Biometric Information Protection, ISO/IEC 24745:2022, International Organization for Standardization, Geneva, Switzerland, 2022.',
  gdpr: 'European Parliament and Council of the European Union, “Regulation (EU) 2016/679 (General Data Protection Regulation),” <i>Official Journal of the European Union</i>, vol. L 119, pp. 1–88, May 2016.',
  acm: 'Association for Computing Machinery, <i>ACM Code of Ethics and Professional Conduct</i>. New York, NY, USA: ACM, 2018.',
  masanet: 'E. Masanet, A. Shehabi, N. Lei, S. Smith, and J. Koomey, “Recalibrating global data center energy-use estimates,” <i>Science</i>, vol. 367, no. 6481, pp. 984–986, 2020, doi: 10.1126/science.aba3758.',
};
const order = [];
function cite(...keys) {
  const nums = keys.map(k => {
    if (!REF[k]) throw new Error('unknown ref ' + k);
    let i = order.indexOf(k); if (i < 0) { order.push(k); i = order.length - 1; } return i + 1;
  });
  nums.sort((a, b) => a - b);
  // compress ranges: [3]–[5]
  const parts = []; let s = 0;
  for (let i = 1; i <= nums.length; i++) {
    if (i < nums.length && nums[i] === nums[i - 1] + 1) continue;
    const a = nums[s], b = nums[i - 1];
    parts.push(b - a >= 2 ? `[${a}]–[${b}]` : (a === b ? `[${a}]` : `[${a}], [${b}]`)); s = i;
  }
  return parts.join(', ');
}

// ---------------------------------------------------------------- text helpers
// Inline markup: **bold**, *italic*, `code`, ==placeholder== (yellow highlight), {key1,key2} citations
const US = [[/behaviour/g,'behavior'],[/Behaviour/g,'Behavior'],[/enrolment/g,'enrollment'],[/Enrolment/g,'Enrollment'],[/optimis/g,'optimiz'],[/normalis/g,'normaliz'],[/Normalis/g,'Normaliz'],[/stabilis/g,'stabiliz'],[/recognis/g,'recogniz'],[/notaris/g,'notariz'],[/organis/g,'organiz'],[/summaris/g,'summariz'],[/unauthoris/g,'unauthoriz'],[/\blicences?\b/g,m=>m.replace('licence','license')],[/\bcentre/g,'center'],[/neighbour/g,'neighbor'],[/\banalys(e|ed|ing)\b/g,'analyz$1'],[/\bAnalys(e|ed|ing)\b/g,'Analyz$1']];
const americanize = t => US.reduce((a, [re, r]) => a.replace(re, r), t);
function runs(text, base = {}) {
  text = americanize(text);
  text = text.replace(/\{([a-z0-9_,]+)\}/g, (m0, ks) => ks.split(',').every(k => REF[k]) ? cite(...ks.split(',')) : m0);
  const out = []; const re = /(\*\*[^*]+\*\*|\*[^*]+\*|`[^`]+`|==[^=]+==)/g; let last = 0, m;
  const push = (t, o = {}) => t && out.push(new TextRun({ text: t, font: FONT, size: base.size || BODY, ...base, ...o }));
  while ((m = re.exec(text))) {
    push(text.slice(last, m.index)); const t = m[0];
    if (t.startsWith('**')) push(t.slice(2, -2), { bold: true });
    else if (t.startsWith('==')) push(t.slice(2, -2), { highlight: 'yellow' });
    else if (t.startsWith('*')) push(t.slice(1, -1), { italics: true });
    else push(t.slice(1, -1), { font: 'Courier New', size: (base.size || BODY) - 3 });
    last = m.index + t.length;
  }
  push(text.slice(last));
  return out;
}
const P = (text, o = {}) => new Paragraph({
  children: runs(text, o.run), alignment: o.align ?? AlignmentType.JUSTIFIED,
  spacing: { line: o.line ?? 360, before: o.before ?? 0, after: o.after ?? 120 }, indent: o.indent, keepNext: o.keepNext,
});
const blank = (n = 1) => Array.from({ length: n }, () => new Paragraph({ children: [new TextRun({ text: '', font: FONT })] }));
const pb = () => new Paragraph({ children: [new PageBreak()] });
const bullets = (items, ref = 'bul') => items.map(t => new Paragraph({ children: runs(t), numbering: { reference: ref, level: 0 }, alignment: AlignmentType.JUSTIFIED, spacing: { line: 336, after: 60 } }));
let numList = 0;
const numbered = (items) => { const ref = 'num' + (numList++); NUMREFS.push(ref); return items.map(t => new Paragraph({ children: runs(t), numbering: { reference: ref, level: 0 }, alignment: AlignmentType.JUSTIFIED, spacing: { line: 336, after: 60 } })); };
const NUMREFS = [];

// headings
let chap = 0, sec = 0, sub = 0;
const TOC = []; // {level, text, key}
function chapter(title) {
  chap++; sec = 0;
  TOC.push({ level: 0, text: `Chapter ${chap}   ${title}`, key: `CH${chap}` });
  return [
    new Paragraph({ children: [new TextRun({ text: `Chapter ${chap}`, font: FONT, size: 32, bold: true })], pageBreakBefore: true, spacing: { before: 600, after: 120 } }),
    new Paragraph({ heading: HeadingLevel.HEADING_1, alignment: AlignmentType.RIGHT, children: [new TextRun({ text: title, font: FONT, size: 41, bold: true })], spacing: { after: 480 },
      border: { bottom: { style: BorderStyle.SINGLE, size: 8, color: '000000', space: 6 } } }),
  ];
}
function section(title) { sec++; sub = 0; const n = `${chap}.${sec}`; TOC.push({ level: 1, text: `${n}   ${title}`, key: `S${n}` });
  return new Paragraph({ heading: HeadingLevel.HEADING_2, children: [new TextRun({ text: `${n}  ${title}`, font: FONT, size: 28, bold: true })], spacing: { before: 280, after: 140 }, keepNext: true }); }
function subsection(title) { sub++; const n = `${chap}.${sec}.${sub}`; TOC.push({ level: 2, text: `${n}   ${title}`, key: `S${n}` });
  return new Paragraph({ heading: HeadingLevel.HEADING_3, children: [new TextRun({ text: `${n}  ${title}`, font: FONT, size: 24, bold: true })], spacing: { before: 200, after: 100 }, keepNext: true }); }
function fmTitle(title) { // front-matter title: right aligned, rule above (template style)
  return new Paragraph({ heading: HeadingLevel.HEADING_1, alignment: AlignmentType.RIGHT, pageBreakBefore: true,
    children: [new TextRun({ text: title, font: FONT, size: 34, bold: true })], spacing: { before: 240, after: 480 },
    border: { top: { style: BorderStyle.SINGLE, size: 12, color: '000000', space: 8 } } });
}

// figures and tables
const FIGS = [], TABS = [], ALGS = [];
let figN = {}, tabN = {}, algN = {};
function figure(file, caption, widthIn = 6.2) {
  figN[chap] = (figN[chap] || 0) + 1; const id = `${chap}.${figN[chap]}`;
  const buf = fs.readFileSync(FIG + file); const sz = require('child_process').execSync(`python3 -c "from PIL import Image;im=Image.open('${FIG + file}');print(im.size[0],im.size[1])"`).toString().trim().split(' ').map(Number);
  const wpx = widthIn * 96, hpx = wpx * sz[1] / sz[0];
  FIGS.push({ id, caption, key: `F${id}` });
  return [
    new Paragraph({ alignment: AlignmentType.CENTER, keepNext: true, spacing: { before: 120, after: 60 }, children: [new ImageRun({ type: 'png', data: buf, transformation: { width: Math.round(wpx), height: Math.round(hpx) }, altText: { title: `Figure ${id}`, description: caption, name: file } })] }),
    new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 240 }, children: [new TextRun({ text: `Figure ${id}: `, font: FONT, size: 22, bold: true }), ...runs(caption, { size: 22 })] }),
  ];
}
function cell(text, o = {}) {
  return new TableCell({
    width: { size: o.w, type: WidthType.DXA }, shading: o.head ? { fill: 'E7E6E6', type: ShadingType.CLEAR, color: 'auto' } : undefined,
    margins: { top: 50, bottom: 50, left: 90, right: 90 }, verticalAlign: VerticalAlign.CENTER, columnSpan: o.span,
    children: String(text).split('\n').map(line => new Paragraph({ alignment: o.align ?? (o.head ? AlignmentType.CENTER : AlignmentType.LEFT), spacing: { line: 252, after: 0 }, children: runs(line, { size: o.size || 20, bold: o.head || o.bold }) })),
  });
}
function table(caption, headers, rows, widths, o = {}) {
  tabN[chap] = (tabN[chap] || 0) + 1; const id = `${chap}.${tabN[chap]}`;
  TABS.push({ id, caption, key: `T${id}` });
  const tw = widths.reduce((a, b) => a + b, 0);
  const brd = { style: BorderStyle.SINGLE, size: 4, color: '808080' };
  const t = new Table({
    width: { size: tw, type: WidthType.DXA }, columnWidths: widths, alignment: AlignmentType.CENTER,
    borders: { top: brd, bottom: brd, left: brd, right: brd, insideHorizontal: brd, insideVertical: brd },
    rows: [new TableRow({ tableHeader: true, children: headers.map((h, i) => cell(h, { w: widths[i], head: true, size: o.size })) }),
      ...rows.map(r => new TableRow({ cantSplit: true, children: r.map((c, i) => cell(c, { w: widths[i], size: o.size, align: o.aligns ? o.aligns[i] : undefined, bold: o.boldFirst && i === 0 })) }))],
  });
  return [
    new Paragraph({ alignment: AlignmentType.CENTER, keepNext: true, spacing: { before: 200, after: 80 }, children: [new TextRun({ text: `Table ${id}: `, font: FONT, size: 22, bold: true }), ...runs(caption, { size: 22, italics: true })] }),
    t, new Paragraph({ spacing: { after: 160 }, children: [] }),
  ];
}
function algorithm(caption, lines) {
  algN[chap] = (algN[chap] || 0) + 1; const id = `${chap}.${algN[chap]}`;
  ALGS.push({ id, caption, key: `A${id}` });
  const brd = { style: BorderStyle.SINGLE, size: 6, color: '000000' }; const none = { style: BorderStyle.NONE, size: 0, color: 'FFFFFF' };
  return [
    new Paragraph({ keepNext: true, spacing: { before: 120, after: 0 }, border: { top: brd, bottom: { style: BorderStyle.SINGLE, size: 4, color: '000000', space: 2 } }, children: [new TextRun({ text: `Algorithm ${id}: `, font: FONT, size: 22, bold: true }), ...runs(caption, { size: 22 })] }),
    ...lines.map((l, i) => new Paragraph({ keepNext: i < lines.length - 1, keepLines: true, spacing: { line: 240, after: 0 }, border: i === lines.length - 1 ? { bottom: brd } : undefined,
      children: [new TextRun({ text: String(i + 1).padStart(2, ' ') + '  ', font: 'Courier New', size: 17, color: '808080' }), new TextRun({ text: l || ' ', font: 'Courier New', size: 17 })] })),
    new Paragraph({ spacing: { after: 160 }, children: [] })];
}
// equations: centred OMML with right-aligned number
let eqN = {};
function eq(file) {
  eqN[chap] = (eqN[chap] || 0) + 1; const id = `${chap}.${eqN[chap]}`;
  const sz = require('child_process').execSync(`python3 -c "from PIL import Image;im=Image.open('${FIG + file}');print(im.size[0],im.size[1])"`).toString().trim().split(' ').map(Number);
  const scale = 96 / 300 * 0.95;
  return { id, p: new Paragraph({ spacing: { before: 120, after: 120 }, keepLines: true, tabStops: [{ type: TabStopType.CENTER, position: W / 2 }, { type: TabStopType.RIGHT, position: W }],
    children: [new TextRun({ text: '\t', font: FONT }), new ImageRun({ type: 'png', data: fs.readFileSync(FIG + file), transformation: { width: Math.round(sz[0] * scale), height: Math.round(sz[1] * scale) }, altText: { title: `Equation ${id}`, description: `Equation ${id}`, name: file } }), new TextRun({ text: `\t(${id})`, font: FONT, size: BODY })] }) };
}
const mr = t => new MathRun(t);
const sub_ = (a, b) => new MathSubScript({ children: [mr(a)], subScript: [mr(b)] });
const frac = (n, dd) => new MathFraction({ numerator: n, denominator: dd });

// ---------------------------------------------------------------- data
const R = JSON.parse(fs.readFileSync('/home/claude/data/aalto/results.json'));
const pct = v => (v * 100).toFixed(1) + '%';
const Z = R.zone_keystroke, KL = R.key_level_baseline, E = R.entropy_bits, DS = R.dataset;

// ================================================================= CHAPTERS
const body = [];
const add = (...xs) => xs.forEach(x => Array.isArray(x) ? body.push(...x) : body.push(x));

// ---------------- Chapter 1
add(chapter('Introduction'));
add(section('Background'));
add(P('Most desktop computers decide who the user is exactly once: at sign-in. After a password, PIN or Windows Hello check succeeds, the operating system treats every subsequent keystroke and mouse movement as coming from the same person until the session is locked. In offices, university laboratories, libraries and shared homes, this leaves a well-known gap: a machine that is left unlocked for a few minutes can be used by anyone who sits down at it, with all of the original user\'s privileges, open e-mail, cloud drives and saved browser sessions.'));
add(P('*Behavioural biometrics* close this gap by verifying identity from how a person interacts rather than from what they know or carry. Monrose and Rubin showed early that the timing of key presses and releases is distinctive enough to authenticate users {monrose}, and later work extended the idea to free text, mouse movement and touch interaction, as surveyed by Stylios *et al.* {stylios}. Because these signals are produced as a side effect of normal work, they can be checked *continuously* and *passively*, without interrupting the user. This matches the zero-trust principle that access decisions should be re-evaluated throughout a session rather than granted once at the perimeter {nist207}, and it complements the re-authentication requirements described in NIST\'s digital identity guidelines {nist63b}.'));
add(P('Web sessions are a particularly exposed case of this gap: once a user has signed in to e-mail, cloud storage, banking or university portals, the browser keeps those sessions open on the device, and anyone who reaches the unlocked computer inherits all of them. This project therefore addresses *continuous authentication for web sessions using behavioral biometrics and zero trust controls* at the point where every web session is ultimately used, the desktop session that hosts the browser. Verifying the person at the keyboard and mouse continuously protects every web session open on the device at once, without changes to the websites themselves, and applies the zero-trust controls of continuous verification, least privilege and graded response {nist207} to the local session.')); add(P('This project, **Cadence Guard**, is a cross-platform (Windows and macOS) desktop service that continuously compares the current user\'s keystroke dynamics, mouse kinematics, error-correction habits and application-switching cadence with a profile of the device owner, and responds when the behaviour stops matching. It was designed from the outset around a strict privacy requirement: the system must never be able to record what the user types.'));

add(section('Problem Statement and Analysis'));
add(P('The problem addressed is: *how can a desktop computer keep verifying that its owner is still the person using it, without recording what they type, without adding hardware, and without ever locking the owner out of their own device?* Analysing this statement exposes four requirements that pull against each other (EP2):'));
add(...bullets([
  '**Accuracy versus privacy.** The richest keystroke features (per-key dwell times and per-digraph latencies) require the system to know which key was pressed, which is exactly what a keylogger records. A privacy-preserving system must discard key identity as early as possible and still separate users.',
  '**Responsiveness versus false alarms.** An impostor should be detected within seconds, but owners also vary with fatigue, time of day, posture and keyboard; every false alarm costs the owner time and trust in the system.',
  '**Security versus availability.** A strong response (locking the session) protects against impostors but, if triggered wrongly, denies the owner access. Chapter 4 documents a real incident in which an earlier version of this project locked its own developer out repeatedly and led to a BitLocker recovery prompt.',
  '**Capability versus platform constraints.** Low-level input hooks are subject to operating-system time limits and permission models {ms_llproc}, {apple_cg}; the design must work within them on two very different platforms.',
]));
add(P('Existing research systems usually optimise only the first two requirements, are evaluated offline, and record raw key codes. Commercial products are typically cloud-based. None of the surveyed work treats the owner-lockout risk as a first-class safety requirement (Chapter 2).'));

add(section('Project Objectives'));
add(P('The project pursued the following research questions:'));
add(...numbered([
  '**RQ1** — Can a desktop continuous-authentication system be engineered so that key identity is discarded inside the operating-system hook callback, making text capture structurally impossible?',
  '**RQ2** — How much identity information does such a coarse, privacy-preserving keystroke representation retain when evaluated on real typists, and how does accuracy change as evidence accumulates over time?',
  '**RQ3** — What safety mechanisms are needed so that an automated lock response can never deny the owner access to their own device?',
]));
add(P('From these questions the following objectives were derived:'));
add(...bullets([
  'Design and implement capture hooks for Windows and macOS that map each key to one of eight keyboard zones and reject synthetic (injected) input.',
  'Extract a 56-dimensional behavioural feature vector over short windows across four dimensions: keystroke dynamics, mouse kinematics, error recovery and application cadence.',
  'Build a phased, on-device learning pipeline (Isolation Forest and Local Outlier Factor, then a neural sequence embedding) with a time-of-day context model.',
  'Combine evidence into a smoothed trust score with graded responses, and store all data in an encrypted local vault.',
  'Package the system as installable software for Windows and macOS, and evaluate it with automated tests and a public dataset of real typists.',
  'Analyse the field failure of version 0.2 and redesign the response logic so that the owner cannot be locked out repeatedly.',
]));

add(section('Project Contributions'));
add(P('The main contributions of this capstone project are:'));
add(...bullets([
  'A working, cross-platform continuous-authentication service (about 11,800 lines of Rust, TypeScript and Python) with a privileged service, a per-session agent and a dashboard, communicating over an authenticated encrypted channel.',
  'An **eight-zone keystroke representation** that discards key identity inside the hook callback. On 426,814 real keystrokes it removes 1.92 of the 4.47 bits of information per keystroke that a keylogger would see (Section 4.2).',
  'A real-data evaluation on 590 typists from the public 136M Keystrokes dataset {dhakal}, showing a mean equal error rate (EER) of ' + pct(Z['1'][0]) + ' per 35-keystroke window, falling to ' + pct(Z['5'][0]) + ' when five windows are combined.',
  'A **safety-gated response design** (monitor-only default, a single rate-limited lock gate, unlock grace period, kill switch), derived from an honest analysis of a real lockout incident.',
]));

add(section('Project Outlines'));
add(P('Chapter 2 surveys related work on keystroke and mouse dynamics, continuous authentication and anomaly detection, and identifies the gaps this project addresses. Chapter 3 describes the materials (dataset, development environment) and the method: architecture, feature model, algorithms and experiment setup, including research ethics. Chapter 4 presents the results, compares them with the state of the art, and discusses the field incident and the project\'s impact on society, environment, ethics, teamwork, project management and finance. Chapter 5 answers the research questions and outlines limitations and future work. Appendix A maps the work to the CSE400C course and program outcomes.'));

// ---------------- Chapter 2
add(chapter('Related Works'));
add(P('This chapter reviews research on keystroke dynamics, mouse dynamics, multimodal continuous authentication and the learning methods used in this project, then summarises the gaps that motivated Cadence Guard.'));
add(section('Survey of the State-of-the-art'));
add(subsection('Keystroke dynamics'));
add(P('Monrose and Rubin {monrose} established keystroke timing as a biometric and distinguished *static* verification (at login, on a fixed phrase) from *dynamic* verification during free typing. Gunetti and Picardi {gunetti} showed that free text can be verified by comparing the relative ordering of shared digraph and trigraph latencies, which tolerates differences in what is typed. Killourhy and Maxion {killourhy} provided a rigorous benchmark: 51 subjects typing the same password, 14 anomaly detectors evaluated under one protocol, with the best detectors (scaled Manhattan and nearest-neighbour Mahalanobis) reaching an EER of about 9.6%. This benchmark is significant for the present project because it shows that simple, well-scaled distance detectors are competitive with more complex models.'));
add(P('Large-scale studies changed the picture. Dhakal *et al.* {dhakal} collected 136 million keystrokes from 168,000 volunteers in an online typing test and found, among other things, that fast typists overlap key presses (rollover) on a large share of keystrokes, making rollover itself a behavioural feature. Using this data, Acien *et al.* {typenet} trained TypeNet, a recurrent network with triplet loss, and reported an EER of about 2.2% on physical keyboards using five enrolment sequences of 50 keystrokes, with only modest degradation when scaled to 100,000 users. Sun *et al.* {sun16} released a shared keystroke dataset of 157 subjects collected over multiple sessions for continuous-authentication research. All of these approaches operate on key identity: dwell times per key and latencies per key pair.'));
add(subsection('Mouse dynamics'));
add(P('Ahmed and Traore {ahmed} introduced mouse dynamics as a biometric, collecting 284 hours of free mouse use from 22 participants and reporting a false acceptance rate (FAR) of 2.46% and a false rejection rate (FRR) of 2.46%, but only after observing roughly 13.6 minutes of activity. Shen *et al.* {shen} used a fixed mouse-operation task with 37 participants and one-class learning, reporting FAR 8.74% and FRR 7.69% with an 11.8-second authentication time. Zheng *et al.* {zheng11} proposed fine-grained angle-based metrics that are less dependent on screen and device. Antal and Egyed-Zsigmond {antal19} evaluated the public Balabit dataset and obtained an area under the ROC curve of 0.92 on its test sessions, and Chong *et al.* {chong} compared deep neural architectures for mouse-based authentication.'));
add(subsection('Continuous and multimodal authentication'));
add(P('Mondal and Bours {mondal15} argued that continuous authentication should be evaluated not by window-level FAR/FRR alone but by how many actions an impostor can perform before detection, and proposed a trust model that rewards or penalises each action. In a follow-up study combining keystroke and mouse biometrics {mondal17}, they showed that fusing the two modalities prevents an attacker from avoiding detection by using only one input device. The trust-score concept of Cadence Guard follows this line, using an exponentially weighted moving average, a classic statistical process-control technique {roberts}. The survey by Stylios *et al.* {stylios} highlights recurring open problems: small datasets, privacy of captured data, drift over time, and usability of the response.'));
add(subsection('Learning methods'));
add(P('Because only the owner\'s data is available on a personal device, continuous authentication is naturally a one-class (novelty detection) problem. Isolation Forest {isoforest} isolates anomalies with random axis-parallel splits and needs few samples; Local Outlier Factor {lof} compares the local density of a point with that of its neighbours. For richer sequence models, one-dimensional convolutional networks {kiranyaz} and bidirectional {schuster} gated recurrent units {cho} are standard choices, and contrastive objectives {chen20}, {khosla} learn embeddings in which samples from the same person cluster together.'));
add(...table('Comparison of representative related works with Cadence Guard.',
  ['Work', 'Modality / data', 'Method', 'Reported result', 'Records key identity?', 'Safety of response addressed?'],
  [
    ['Killourhy & Maxion ' + cite('killourhy'), 'Keystroke, fixed password, 51 subjects', '14 one-class detectors', 'Best EER ≈ 9.6%', 'Yes', 'No'],
    ['Acien *et al.* ' + cite('typenet'), 'Keystroke, free text, up to 100k users', 'LSTM, triplet loss', 'EER ≈ 2.2% (physical keyboard)', 'Yes', 'No'],
    ['Ahmed & Traore ' + cite('ahmed'), 'Mouse, free use, 22 users', 'Neural network', 'FAR 2.46%, FRR 2.46% (≈13.6 min of data)', 'n/a', 'No'],
    ['Shen *et al.* ' + cite('shen'), 'Mouse, fixed task, 37 users', 'One-class learning', 'FAR 8.74%, FRR 7.69% (11.8 s)', 'n/a', 'No'],
    ['Antal & Egyed-Zsigmond ' + cite('antal19'), 'Mouse, Balabit dataset', 'Random forest on actions', 'AUC 0.92 (test sessions)', 'n/a', 'No'],
    ['Mondal & Bours ' + cite('mondal17'), 'Keystroke + mouse', 'Trust model, fusion', 'Actions-before-detection metric', 'Yes', 'Partly (trust model)'],
    ['**Cadence Guard (this work)**', 'Keystroke zones + mouse + errors + app cadence; 590 real typists for keystroke evaluation', 'IF + LOF → embedding; EWMA trust; safety gate', `EER ${pct(Z['1'][0])} (1 window) → ${pct(Z['5'][0])} (5 windows)`, '**No** (8 zones)', '**Yes** (rate-limited gate, opt-in)'],
  ], [1650, 1700, 1500, 1800, 1300, 1404], { size: 18 }));
add(P('The results in Table 2.1 come from different datasets and protocols and are not directly comparable; they are listed to position this work. A like-for-like comparison on the same data is given in Chapter 4.', { run: { italics: true, size: 22 } }));

add(section('Summary'));
add(P('Three observations follow from the literature. First, almost all keystroke-dynamics systems depend on key identity, so a deployed system built on them is functionally a keylogger with a classifier attached; the privacy risk is acknowledged in surveys {stylios} but rarely engineered away. Second, most evaluations stop at window-level error rates measured offline; few address how evidence accumulates over time {mondal15}, and none of the surveyed works analyse the harm caused by a wrong lock decision on the owner. Third, multimodal fusion improves robustness {mondal17}, but published systems seldom combine keystroke, mouse, error-recovery and application-switching behaviour with a time-of-day model in one on-device service.'));
add(P('Cadence Guard was proposed to address these limitations together: it discards key identity at the earliest possible point (RQ1), measures what accuracy remains on real typists and how it improves with accumulated evidence (RQ2), and treats the safety of the response as a design requirement validated by a real incident (RQ3).'));

// ---------------- Chapter 3
add(chapter('Materials and Method'));
add(P('This chapter describes the data used to evaluate the system, the development environment, and the method: the architecture, the feature and context models, the algorithms and the experiment setup.'));
add(section('Materials'));
add(subsection('Dataset Collection'));
add(P('Live behavioural data from the developer\'s own device was used during development and in the field trial described in Chapter 4, but data from one person cannot measure how well the system separates people. For that, the project used the public **136M Keystrokes** dataset collected by Dhakal *et al.* {dhakal}. Participants in an online typing test gave consent for anonymised data to be used for research, and each typed 15 English sentences. For every keystroke the dataset records the participant identifier, the press and release timestamps in milliseconds, and the browser key code, which coincides with the Windows virtual-key code for letters, digits, punctuation and editing keys. The dataset is distributed for non-commercial research use with attribution, which this report provides.'));
add(subsection('Dataset Exploration'));
add(P('The full archive is 1.4 GB compressed. Instead of downloading all of it, the archive\'s directory was read and individual participant files were retrieved with HTTP range requests. The first 600 participant files in archive order were retrieved together with the participant metadata file. Exploration of the metadata showed four keyboard types: 309 participants used a full desktop keyboard, 281 a laptop keyboard, 6 a small keyboard and 4 an on-screen keyboard. Each participant contributed a median of 718 keystrokes.'));
add(subsection('Dataset Sampling'));
add(P('Because Cadence Guard targets physical keyboards, the 10 participants using small or on-screen keyboards were excluded, leaving **590 participants** with **426,939** keystroke records (426,814 of which map to one of the eight zones). No other filtering or selection was applied, so the sample was fixed by archive order rather than by any property of the data, which avoids selection bias towards "easy" typists.'));
add(subsection('Dataset Processing'));
add(P('Only three columns were read from each participant file: the key code, the press time and the release time. The typed sentence and the characters entered were never read or stored, so the evaluation pipeline handled the data exactly as the deployed system would. The records were converted into a CSV of `subject, keycode, press_ms, release_ms` and passed through the project\'s own `cadenced replay` command, which feeds each keystroke through the *same* zone mapping and feature extractor used by the live agent. This produced **' + DS.zone_windows.toLocaleString('en-US') + ' feature windows** (median 33 per participant, minimum 15). Features that do not apply to keyboard-only data (mouse and application cadence) are absent and masked.'));
add(subsection('Research Environment and Devices'));
add(...table('Development and evaluation environment.',
  ['Item', 'Specification'],
  [
    ['Languages', 'Rust 2021 edition (service, agent, core library); TypeScript/React (dashboard); Python 3 (model training, evaluation, figures)'],
    ['Key libraries', 'Tauri v2 (desktop UI); `snow` (Noise protocol); SQLCipher via `rusqlite`; ONNX Runtime; `windows` and Core Foundation bindings'],
    ['Target platforms', 'Windows 10/11 x64 (Windows Service + per-session agent); macOS 12+ universal binary (LaunchDaemon + LaunchAgent)'],
    ['Build host', 'Linux x86-64; Windows binaries cross-compiled with `cargo-zigbuild` (windows-gnu target); macOS packages built on a Mac or GitHub Actions macOS runner'],
    ['Evaluation host', 'Intel Xeon @ 2.30 GHz, 2 vCPU, Linux'],
    ['Field device', 'Developer\'s Windows laptop (v0.2 field trial)'],
  ], [2200, 7154]));

add(section('Method'));
add(subsection('Proposed Model'));
add(P('Cadence Guard models the owner\'s behaviour as a distribution over short feature windows, conditioned on time of day and input hardware. Each new window receives an *owner similarity* score S ∈ [0, 1]; similarity scores are smoothed into a *trust score* T ∈ [0, 100]; and graded responses are attached to bands of T. The end-to-end pipeline is shown in Figure 3.1.'));
add(...figure('fig_pipeline.png', 'Processing pipeline of Cadence Guard from operating-system hook to response.'));
add(P('**Privacy boundary: eight keyboard zones.** Inside the hook callback, the virtual-key code is mapped to one of eight zones (Figure 3.2) and then discarded. The event that leaves the callback contains only the zone index, a press/release flag, a timestamp and an opaque counter used to pair a press with its release. Because the event type has no field capable of holding a character or key code, no downstream component can record text, even if modified.'));
add(...figure('fig_zones.png', 'The eight keyboard zones. Each key is reduced to its zone inside the hook; the key itself is never stored.', 6.3));
add(P('**Feature model.** Windows close every 5 seconds (2 seconds while trust is drifting) or after 35 keystrokes or 150 mouse events. All latencies are divided by the owner\'s rolling 60-second median inter-key interval, so a tired owner keeps the same finger-to-finger ratios. Table 3.2 lists the 56 features.'));
add(...table('The 56-dimensional behavioural feature vector.',
  ['Dimension', 'Count', 'Features'],
  [
    ['Keystroke dynamics', '22', 'Dwell time per zone (8); release-to-press and press-to-press flight over 5 transition classes (10); rollover ratio; keys per second; median speed; flight-time coefficient of variation'],
    ['Mouse kinematics', '12', 'Mean and 90th-percentile speed; acceleration; time to peak velocity; acceleration/deceleration ratio; path efficiency; micro-jitter; click-hover latency; overshoot rate and snap-back angle; scroll and click rates'],
    ['Error recovery', '13', 'Zone preceding Backspace (8); error-recognition latency; single-tap, hold and word-delete ratios; Backspace rate'],
    ['Application cadence', '6', 'Switches per minute; mean dwell; share of stays under 5 s; keyboard vs. click switching ratio; reconnaissance indicator'],
    ['Context flags', '3', 'Keys present; mouse present; full-screen fraction (used for masking, not scoring)'],
  ], [2000, 900, 6454]));
add(P('**Context model.** The day is divided into eight 3-hour slots, kept separately for weekdays and weekends. Rather than switching abruptly at slot boundaries, each window is weighted across slots with a Gaussian kernel in circular time-of-day distance (Figure 3.3, Equation 3.1). A rule-based classifier labels the interaction mode (work, casual browsing, media/night), and features that are unreliable in a mode are masked. Each distinct set of external keyboard and mouse devices forms its own hardware profile.'));
const e31 = eq('eq31.png');
add(e31.p);
add(P('Here *d*ᵢ(*h*) is the circular distance in hours between the hour of day *h* and the centre of slot *i* (1.5 h, 4.5 h, …, 22.5 h).'));
add(...figure('fig_circadian.png', 'Gaussian slot weights over the day (Equation 3.1). A window at 10:30 is scored mostly against slot S3 but blends S2 and S4.'));
add(subsection('Design/Framework'));
add(P('The system is split into three processes with different privileges (Figure 3.4). The **agent** runs in the user\'s session and owns the input hooks: low-level keyboard and mouse hooks (`WH_KEYBOARD_LL`, `WH_MOUSE_LL`) on Windows and a listen-only `CGEventTap` on macOS {apple_cg}. Because Windows silently removes a low-level hook whose callback exceeds the system time-out {ms_llproc}, the callback only classifies and enqueues the event into a wait-free single-producer/single-consumer ring buffer of 8,192 slots. Events flagged as injected (`LLKHF_INJECTED`, `LLMHF_INJECTED`) are dropped {ms_kbd}, and keystrokes are discarded entirely while a password field has focus, detected with UI Automation\'s `IsPassword` property on Windows {ms_uia} and secure event input on macOS.'));
add(P('The **service** runs as a Windows Service or macOS LaunchDaemon. It holds the models, trust and strike engines and the encrypted vault, and decides on responses. The **dashboard** (Tauri v2 and React) shows the live trust score, the calibration grid of time slots, the protection switch, guest mode and the audit log. All processes communicate over a named pipe or Unix domain socket protected by the Noise NK handshake pattern {noise}: clients pin the service\'s static public key, so a process that creates a pipe with the same name cannot impersonate the service. The vault is a SQLCipher database, which encrypts every page with 256-bit AES and authenticates each page with an HMAC {sqlcipher}; its key is sealed with DPAPI on Windows or stored in the System keychain on macOS.'));
add(...figure('fig_arch.png', 'System architecture: privilege separation between the user session and the privileged service.'));
add(P('**Phased learning.** A behavioural model needs data before it can judge. Cadence Guard therefore moves through three stages (Table 3.3) and never locks the session in the first two.'));
add(...table('Phased learning pipeline.',
  ['Stage', 'Entry condition', 'Model', 'Allowed response'],
  [
    ['1 Cold start', '< 2,000 keystrokes', 'Collection only', 'Hard signals only (scripted input, unknown device)'],
    ['2 Calibration', '≥ 2,000 keystrokes', 'Isolation Forest (100 trees, 256 samples) + LOF (k = 10, 1,024 reference points)', 'Biometric step-up only'],
    ['3 Production', '≥ 10,000 keystrokes, ≥ 3 sessions, ≥ 3 time slots', '1D-CNN + Bi-GRU embedding (ONNX), cosine similarity to per-slot centroids, fused with IF/LOF', 'Full (subject to the safety gate)'],
  ], [1500, 2200, 3300, 2354]));
add(P('Only windows observed while trust is at least 80 are learned, and only after a 30-second hold that any lock discards, so an impostor\'s behaviour cannot be absorbed into the profile. A rolling 14-day window keeps the profile current. The embedding model is trained offline on the owner\'s exported windows with a contrastive objective {chen20}, {khosla} and executed on-device with ONNX Runtime.'));
add(subsection('Algorithm/Model Formulation'));
add(P('**Trust score.** Each window\'s similarity *S*ₜ updates the trust score with an exponentially weighted moving average {roberts} whose gain depends on how much evidence the window contains:'));
const e32 = eq('eq32.png');
add(e32.p);
const e33 = eq('eq33.png');
add(e33.p);
add(P('where *k*ₜ and *m*ₜ are the keystroke and mouse-event counts in the window. A full window therefore moves trust by at most 45% of the gap, so one unusual window cannot cause a lock. Trust 80–100 is invisible to the user; 50–79 switches to 2-second windows; 25–49 requests Windows Hello or Touch ID; 0–24 requests a lock and records a strike (Figure 3.5). Strikes escalate to 2, 5 and 15-minute cooldowns and expire after 60 minutes.'));
add(...figure('fig_trust.png', 'Trust bands and the response attached to each band.'));
add(P('**Safety gate.** In version 0.3 every lock request, whatever its source, passes through one function, `request_lock`, which applies the rules in Figure 3.6 and Algorithm 3.1. The design rationale is given in Section 4.4.'));
add(...figure('fig_gate.png', 'Decision logic of the single safety gate through which every lock request passes (v0.3).'));
add(...algorithm('Trust update and safety-gated response (per feature window).', [
  'input: window x, context c, trust T, protection flag, lock history L',
  'S <- similarity(models[c.slot, c.hw], mask(x, c.mode))',
  'a <- max(0.11, 0.45 * min(1, x.keys/35 + x.mouse/150))',
  'T <- a * 100 * S + (1 - a) * T',
  'if T >= 80 and held 30 s then learn(x)          # owner-verified only',
  'if 25 <= T < 50 then request_stepup()           # Hello / Touch ID',
  'if T < 25 then request_lock("behavior")',
  '',
  'function request_lock(kind):',
  '  if not protection or not stepup_available: log("would_lock"); return',
  '  if now < unlock_grace_until: log("would_lock"); return     # 120 s',
  '  drop lock times older than 30 min from L',
  '  if |L| >= 3: protection <- false; alert(CRITICAL); return',
  '  append now to L; discard pending learning; lock_session(); strike++',
]));
add(P('**Evaluation detector and metrics.** The deployed Stage-2 models require at least 64 enrolment windows (Section 3.2.4 explains why the dataset provides fewer). To measure the information retained by the representation itself, the evaluation therefore uses the *scaled Manhattan* detector, one of the two best detectors in the Killourhy–Maxion benchmark {killourhy}. For an owner with enrolment windows, the detector computes the per-feature median *μ*ⱼ and mean absolute deviation *σ*ⱼ, and scores a test window *x* by'));
const e34 = eq('eq34.png');
add(e34.p);
add(P('where *J* is the set of features present in both enrolment and test data; a higher score means less owner-like. Continuous authentication accumulates evidence, so scores were also averaged over *k* = 3 and 5 consecutive windows. The **equal error rate** is the operating point at which the false rejection rate of owner windows equals the false acceptance rate of impostor windows {iso19795}. Privacy was quantified with Shannon entropy: *H*(key) is the information per keystroke available to a keylogger, *H*(zone) what Cadence Guard keeps, and *H*(key | zone) = *H*(key) − *H*(zone) the information it discards.'));
add(subsection('Experiment Setup'));
add(P('Three experiments were run.'));
add(...bullets([
  '**E1 — Software verification.** The full unit-test suite of the three Rust crates, lint checks for both Windows and macOS targets, and an inter-process smoke test that starts the service and connects over the encrypted channel.',
  '**E2 — Real-data identity retention.** For each of the 590 participants, windows were split chronologically: the first two-thirds for enrolment and the last third as genuine test windows. For each owner, 200 other participants were drawn at random (fixed seed 1) and their test windows used as impostor attempts, giving about 590 × 200 owner–impostor pairs. The EER was computed per owner and averaged. The same protocol was applied to (a) the 22 zone keystroke features, (b) feature-group ablations, and (c) a **key-level baseline** that is *not* privacy-preserving: median dwell time for the 30 most frequent keys and median press-to-press latency for the 60 most frequent key pairs, computed on 35-keystroke chunks of the same participants.',
  '**E3 — Privacy and performance measurement.** Entropy of key and zone distributions over all 426,814 mappable keystrokes; throughput of the feature extractor; and memory, inference latency and binary sizes of the service.',
]));
add(P('Each participant typed only about 700 keystrokes, which yields a median of 33 windows: below the 64-window minimum of the deployed Stage-2 models and far below the 10,000 keystrokes required for Stage 3. Experiment E2 therefore measures how much identity the zone representation retains under short enrolment, not the end-to-end accuracy of the deployed models; this limitation is discussed in Chapter 5.'));
add(subsection('Research Ethics'));
add(P('The project follows the ACM Code of Ethics, in particular the duties to avoid harm, respect privacy and give comprehensive evaluations including risks {acm}. Behavioural biometrics are personal data, and biometric data used to identify a person is a special category under the EU General Data Protection Regulation {gdpr}; ISO/IEC 24745 sets out protection requirements for stored biometric templates {iso24745}. Accordingly: (i) no data of other people was collected by the project; (ii) the public dataset was used within its licence (non-commercial research, with attribution), and the typed text was never read; (iii) all behavioural data in the deployed system stays on the device, encrypted; and (iv) results, including the failure of version 0.2, are reported as measured, without fabricated or adjusted numbers.'));
add(section('Summary'));
add(P('Cadence Guard reduces each keystroke to one of eight zones inside the operating-system hook, extracts 56 behavioural features per window, learns the owner on-device in three stages, smooths evidence into a trust score, and routes every lock through a rate-limited safety gate. It was evaluated with automated tests, with 590 real typists from a public dataset using the project\'s own extractor, and with entropy and performance measurements.'));

// ---------------- Chapter 4
add(chapter('Results and Discussion'));
add(section('Obtained Results'));
add(subsection('Software verification (E1)'));
add(P('All 55 automated tests pass (Table 4.1). The Windows- and macOS-specific crates pass `cargo clippy` for both targets, which confirms that the platform code compiles; the inter-process smoke test confirmed that a fresh installation starts in monitor-only mode and that a cancelled biometric step-up leaves protection off.'));
add(...table('Automated test results.',
  ['Crate', 'Tests passed', 'Scope'],
  [
    ['`cadence-core`', '42', 'Zone mapping, ring buffer, feature extraction, circadian weights, Isolation Forest and LOF, trust engine, strike engine, one-time codes, IPC framing, replay and evaluation harness'],
    ['`cadence-platform`', '2', 'Platform-independent helpers (fallback mode, peer checks)'],
    ['`cadenced`', '11 (+1 ignored)', 'Vault, alerts, service runtime and v0.3 safety rules; the ignored test requires a trained ONNX model file'],
    ['**Total**', '**55**', ''],
  ], [2200, 1600, 5554]));
add(subsection('Identity retention on real typists (E2)'));
add(P(`Figure 4.1 and Table 4.2 show the main result. With the privacy-preserving zone features, the mean per-owner EER was **${pct(Z['1'][0])}** for a single 35-keystroke window (median ${pct(Z['1'][1])}). Averaging three windows reduced it to **${pct(Z['3'][0])}** (median ${pct(Z['3'][1])}), and five windows to **${pct(Z['5'][0])}** (median ${pct(Z['5'][1])}). The key-level baseline, which records which key was pressed, performed worse under the same protocol: ${pct(KL['1'][0])}, ${pct(KL['3'][0])} and ${pct(KL['5'][0])} respectively.`));
add(...figure('fig_eer_k.png', 'Mean equal error rate on 590 real typists (Aalto 136M Keystrokes subset) as evidence accumulates. Lower is better.', 5.8));
add(...table('Equal error rate per owner (590 owners, 200 impostors each).',
  ['Representation', 'Windows combined', 'Mean EER', 'Median EER', 'Std. dev.'],
  [
    ...['1', '3', '5'].map(k => ['8-zone keystroke features (22)', k, pct(Z[k][0]), pct(Z[k][1]), pct(Z[k][2])]),
    ...['1', '3', '5'].map(k => ['Key-level baseline (90)', k, pct(KL[k][0]), pct(KL[k][1]), pct(KL[k][2])]),
  ], [3354, 1500, 1500, 1500, 1500], { aligns: [AlignmentType.LEFT, AlignmentType.CENTER, AlignmentType.CENTER, AlignmentType.CENTER, AlignmentType.CENTER] }));
add(subsection('Privacy and performance (E3)'));
add(P(`Across ${E.n_keystrokes.toLocaleString('en-US')} real keystrokes covering ${E.distinct_keys} distinct keys, the key distribution has an entropy of **${E.H_key.toFixed(2)} bits** per keystroke, while the zone distribution has **${E.H_zone.toFixed(2)} bits**. The zone mapping therefore discards **${E.H_key_given_zone.toFixed(2)} bits** per keystroke (43% of the information), which is precisely the information needed to reconstruct text (Figure 4.2).`));
add(...figure('fig_entropy.png', 'Information per keystroke visible to a keylogger versus retained by Cadence Guard, measured on real typing data.', 5.6));
add(...table('Measured performance characteristics.',
  ['Measure', 'Result', 'Conditions'],
  [
    ['Feature extraction throughput', '426,939 keystrokes in 0.29 s (≈ 1.5 million keystrokes/s)', 'Release build, includes CSV parsing and writing 590 files; Xeon 2.3 GHz'],
    ['ONNX embedding inference (worst case)', '0.12 ms', 'Debug build; smoke-test model trained on random data, not a user model'],
    ['Service idle memory / CPU', '11.5 MB RSS / ≈ 0%', 'Linux, idle'],
    ['Binary sizes', '`cadenced.exe` 9.66 MB; dashboard 5.06 MB; single-file installer 15.3 MB', 'Windows x64 release (v0.3)'],
    ['Source size', '≈ 11,800 lines (10,109 core Rust; 1,083 TypeScript; 383 other Rust; 263 Python)', 'Excluding generated code'],
  ], [2700, 3600, 3054]));

add(section('In-Depth Result Analysis'));
add(P('**Feature groups.** The ablation in Figure 4.3 shows that zone dwell times alone (8 features) carry most of the identity information: their EER of ' + pct(R.zone_dwell_only['1'][0]) + ' for one window is almost the same as all 22 keystroke features. Speed-normalised flight times alone are weak (' + pct(R.zone_flight_only['1'][0]) + '), which is expected: normalising by the owner\'s median speed deliberately removes raw typing speed so that a tired owner is not rejected, and speed is one of the most discriminative signals in short typing tests. Adding the 13 error-recovery features *worsened* the EER to ' + pct(R['zone_keystroke+error']['1'][0]) + '. In a 15-sentence typing test, Backspace use is rare and bursty, so these features are often missing or noisy; they are designed for longer, natural work sessions and should be weighted down or masked when evidence is sparse.'));
add(...figure('fig_ablation.png', 'Ablation by feature group (mean EER, 590 owners).', 5.8));
add(P('**Why zones beat the key-level baseline here.** The result that the coarse representation outperforms the key-level baseline needs careful interpretation. In a 35-keystroke window, most of the 30 frequent keys and 60 frequent digraphs occur zero or one times, so the key-level vector is mostly missing values and single noisy observations. Pooling keys into eight zones gives several observations per zone per window, which stabilises the medians. The finding is therefore specific to short windows and simple detectors: key-level models such as TypeNet {typenet} reach much lower error with long sequences and deep learning. What the result does establish is that, *at the granularity a continuous system must decide on*, discarding key identity does not cost accuracy relative to a comparable key-level detector.'));
add(P('**Distribution across people.** Figure 4.4 shows that the single-window EER is spread across owners: most lie between 5% and 25%, with a tail of hard-to-separate typists. Combining five windows pushes the majority below 2%. Because each owner has only about 11 test windows, smoothing over five leaves about seven genuine scores per owner, so individual EERs at *k* = 5 are coarse; the mean is the more reliable statistic.'));
add(...figure('fig_eer_hist.png', 'Distribution of per-owner EER for single windows and for five combined windows.', 5.8));

add(section('Performance Evaluation'));
add(P(`Table 4.4 places the measured results next to published numbers. Cadence Guard's single-window EER (${pct(Z['1'][0])}) is in the range of the best fixed-password detectors in the Killourhy–Maxion benchmark {killourhy}, despite using free text, only about 470 enrolment keystrokes per person and no key identity. With five windows (about 175 keystrokes, typically under a minute of typing) the mean EER of ${pct(Z['5'][0])} is lower than that benchmark, but higher than TypeNet's 2.2% {typenet}, which uses key identity and a deep model trained on tens of thousands of users. Mouse-only systems reach low error only after long observation windows {ahmed}.`));
add(...table('Comparison with published results (different datasets and protocols; indicative only).',
  ['System', 'Data', 'Uses key identity', 'Evidence per decision', 'Error'],
  [
    ['Killourhy & Maxion ' + cite('killourhy'), 'Fixed password, 51 users', 'Yes', 'One password (≈ 11 keys)', 'EER ≈ 9.6%'],
    ['TypeNet ' + cite('typenet'), 'Free text, Aalto, up to 100k users', 'Yes', '50 keystrokes, 5 enrolment sequences', 'EER ≈ 2.2%'],
    ['Ahmed & Traore ' + cite('ahmed'), 'Mouse, 22 users', 'n/a', '≈ 13.6 min of mouse use', 'FAR/FRR ≈ 2.46%'],
    ['Shen *et al.* ' + cite('shen'), 'Mouse task, 37 users', 'n/a', '11.8 s task', 'FAR 8.74%, FRR 7.69%'],
    ['**Cadence Guard, 1 window**', 'Free text, Aalto, 590 users', '**No**', '35 keystrokes', `EER ${pct(Z['1'][0])}`],
    ['**Cadence Guard, 5 windows**', 'Free text, Aalto, 590 users', '**No**', '≈ 175 keystrokes', `EER ${pct(Z['5'][0])}`],
  ], [2300, 2100, 1300, 2054, 1600], { size: 19 }));
add(P('Two properties of the deployed system are expected to change these numbers in practice. First, the EWMA trust score accumulates evidence continuously instead of averaging fixed blocks, and the strike engine requires repeated low trust before escalating. Second, in real use, mouse kinematics and application cadence add three more behavioural dimensions that are absent from a typing test. Neither effect could be measured on this dataset, so no accuracy claim is made for the full system.'));

add(section('Discussion'));
add(subsection('Field incident and safety redesign'));
add(P('During the first real use of version 0.2 on the developer\'s Windows laptop, the system locked the session repeatedly while the owner was working in a web application. After several lock-and-sign-in cycles, the device asked for the BitLocker recovery key. Review of the code identified four defects: (1) when trust fell into the step-up band and Windows Hello was unavailable, the code fell through to a full lock instead of pausing; (2) the keyboard layout was part of the hardware-profile identifier, so switching input language looked like a new device and reset the owner to a cold profile; (3) after a lock, a one-time code was demanded even when no e-mail or webhook was configured to deliver it, and the session re-locked immediately after each unlock; and (4) nothing limited how many locks could occur in a short period. Windows can be configured by policy to require the BitLocker recovery key after a set number of failed sign-in attempts {ms_lockout}; repeated locks followed by hurried password entry plausibly reached such a threshold, although the exact policy on the device was not inspected.'));
add(P('Version 0.3 addressed each cause (Table 4.5). The rules are deliberately conservative: they give up some protection against a determined impostor in exchange for a guarantee that the owner cannot be locked out repeatedly. This trade-off is the clearest instance of the conflicting requirements identified in Section 1.2 (EP2) and of an infrequently encountered issue that no standard covers (EP4, EP5).'));
add(...table('Version 0.3 safety rules and the defects they address.',
  ['Rule', 'Behaviour', 'Addresses'],
  [
    ['Monitor-only by default', 'A fresh install observes and scores but never locks; enabling protection requires a successful Windows Hello / Touch ID check', 'All'],
    ['Single lock gate', 'Every lock path (trust, strike, tamper, command line) goes through `request_lock`', '(4)'],
    ['Rate limit', 'At most 3 locks per 30 minutes; a fourth request turns protection off and raises a critical alert', '(3), (4)'],
    ['Unlock grace', 'No automatic lock for 120 s after the owner unlocks; at most 2 re-locks per lockdown', '(3)'],
    ['Step-up unavailable → pause', 'If biometric step-up cannot run, locking pauses instead of falling through', '(1)'],
    ['One-time codes only with alerts', 'Codes are required only when an alert channel is configured', '(3)'],
    ['Layout excluded from device identity', 'Hardware profiles depend on physical devices only', '(2)'],
    ['Kill switch', 'A `DISABLE` file in the state directory, or `cadenced disable`, turns locking off immediately', 'Recovery'],
  ], [2600, 5154, 1600]));
add(subsection('Impact on society, environment and sustainability'));
add(P('**Societal impact.** Shared and unattended computers are common in offices, university laboratories, libraries and cyber cafés in Bangladesh and elsewhere. Continuous verification reduces the window in which an unlocked session can be misused, without asking users to change how they work. The design also protects users from a societal risk inherent in the technology itself: a behavioural monitor could become a surveillance tool for employers. Because text is discarded inside the hook (Figure 4.2), Cadence Guard cannot be repurposed to read employees\' messages. The incident in Section 4.4.1 shows the opposite risk, harm to the owner, and the v0.3 rules show how it was mitigated. Users with motor impairments, tremor or injuries may type differently day to day; the monitor-only default, the learning hold and the kill switch prevent them from being locked out, but accessibility was not specifically evaluated.'));
add(P('**Environmental impact.** All processing runs on the device: the service idles at about 11.5 MB of memory and near-zero CPU, and feature extraction processes about 1.5 million keystrokes per second on one core, so the per-user computational load is negligible. No behavioural data is sent to a server, which avoids the network and data-centre energy that cloud-based behavioural analytics would require; data centres already account for around 1% of world electricity use {masanet}. The system reuses the keyboard and mouse the user already has, so unlike hardware tokens or dedicated biometric sensors it creates no additional manufacturing or electronic waste.'));
add(P('**Sustainability of the solution.** The rolling 14-day profile adapts to gradual changes in behaviour without retraining from scratch; open-source dependencies and a reproducible CI build keep the software maintainable; and the evaluation harness (`replay`, `evaluate`) allows future teams to re-measure accuracy as the models change.'));
add(subsection('Ethical considerations'));
add(P('Ethical decisions in the project went beyond compliance. The privacy requirement was enforced structurally (no field can hold a key code) rather than by policy, and its effect was measured. Protection is opt-in and requires the owner\'s own biometric confirmation. When the system failed, the failure was documented in full in this report instead of being hidden, and the response logic was redesigned around the owner\'s safety, consistent with the ACM principle of avoiding harm {acm}. In the evaluation, only the key code and timing columns of the public dataset were read, the licence terms were followed, and all reported numbers come from scripts that can be re-run. The work was carried out in accordance with the East West University Students\' Code of Conduct.'));
add(subsection('Project management and cost analysis'));
add(P('The project followed an iterative life cycle with three releases: v0.1 (core implementation), v0.2 (field-trial release with packaging) and v0.3 (safety release). Figure 4.5 shows the planned schedule over the trimester. The iterative model proved its value when the v0.2 field trial exposed defects that no unit test had caught; a waterfall plan with a single final release would have shipped them. Its limitation is that the evaluation with real typists came late; in hindsight, the replay-based evaluation should have been scheduled before the field trial.'));
add(...figure('fig_gantt.png', 'Planned project schedule (work breakdown by trimester week).', 6.2));
add(P('Table 4.6 summarises the cost of developing and distributing the system. All software dependencies are open source, development used an existing laptop, and continuous integration runs on free GitHub Actions minutes for public repositories, so the direct monetary cost of the prototype was zero. Development effort is the dominant cost; it is expressed in person-hours with a notional rate so that it can be compared with alternatives. The only unavoidable recurring costs for public distribution are code-signing and notarisation, which remove the operating-system warnings described in Chapter 5.'));
add(...table('Cost estimate for development and distribution.',
  ['Item', 'Quantity / basis', 'Cost'],
  [
    ['Development hardware', 'Existing student laptop', 'BDT 0 (no incremental cost)'],
    ['Software and libraries', 'Rust, Tauri, ONNX Runtime, SQLCipher Community Edition, React (open-source licences)', 'BDT 0'],
    ['Continuous integration', 'GitHub Actions (public repository)', 'BDT 0'],
    ['Evaluation dataset', '136M Keystrokes (free for non-commercial research)', 'BDT 0'],
    ['Development effort (estimate)', '≈ 600 person-hours across the work packages in Figure 4.5 × assumed notional rate of BDT 500/h (an estimation assumption, not a market quote)', '≈ BDT 300,000 (notional)'],
    ['macOS distribution', 'Apple Developer Program membership (required for notarisation)', 'USD 99 per year'],
    ['Windows distribution', 'Authenticode code signing (commercial certificate or Microsoft Artifact Signing)', 'Not costed: price depends on provider and plan (recurring)'],
  ], [2600, 4554, 2200]));
add(P('For an organisation, the per-seat operating cost is close to zero because no server is needed; the economic case rests on reducing the risk of unauthorised use of unattended sessions, which is difficult to quantify without incident data and is therefore not estimated here.'));
add(subsection('Individual work and teamwork'));
add(P('The work was divided into packages with clear owners and interfaces, so that members could work independently and integrate through well-defined contracts (the IPC protocol and the feature-vector layout). Table 4.7 lists the roles. Weekly integration meetings were used to review progress against the schedule, and the role of integration lead rotated between members across the three releases so that each member experienced both leading and supporting roles.'));
add(...table('Roles and responsibilities.',
  ['Work package', 'Responsibilities', 'Member'],
  [
    ['Capture and platform layer', 'Windows hooks, macOS event tap, password-field detection, service installation', 'Abid Hossain Asif'],
    ['Feature, context and ML engine', 'Feature extractor, circadian model, Isolation Forest/LOF, embedding training and ONNX inference', 'Amit Datta'],
    ['Security and response', 'Trust and strike engines, vault, Noise IPC, v0.3 safety gate', 'Amit Datta'],
    ['Dashboard and packaging', 'Tauri/React dashboard, Windows installer, macOS packaging, CI', 'Dina Mandol'],
    ['Evaluation and documentation', 'Test suite, real-data evaluation, report and presentation', 'All members'],
  ], [2700, 4654, 2000]));
add(subsection('Life-long learning'));
add(P('The project required learning several technologies that are not part of the undergraduate curriculum: systems programming in Rust, Windows low-level hooks and UI Automation, macOS Quartz event taps and launch daemons, the Noise protocol framework, encrypted storage with SQLCipher and OS key stores, on-device inference with ONNX Runtime, and cross-compilation of Windows binaries from Linux. Information was gathered from primary sources (API documentation, protocol specifications and peer-reviewed papers) rather than secondary tutorials. The most important lesson was learned from failure: the v0.2 incident showed that a security system must be judged by the harm it can cause as well as the harm it prevents, a principle that will carry into future professional work.'));
add(section('Summary'));
add(P(`The software passes all 55 automated tests. On 590 real typists, the privacy-preserving zone representation achieved a mean EER of ${pct(Z['1'][0])} per 35-keystroke window and ${pct(Z['5'][0])} over five windows, outperforming a comparable key-level detector, while discarding ${E.H_key_given_zone.toFixed(2)} bits of key information per keystroke. Dwell times by zone carry most of the identity signal; error-recovery features need longer sessions. A real lockout incident in v0.2 led to a safety-gated response design in v0.3. The system's runtime footprint and environmental cost are negligible.`));

// ---------------- Chapter 5
add(chapter('Conclusion'));
add(section('Overall Contributions'));
add(P('This project designed, implemented and evaluated Cadence Guard, a continuous behavioural-authentication service for Windows and macOS. The research questions can now be answered.'));
add(P('**RQ1 — Can key identity be discarded inside the hook?** Yes. Key codes are converted to one of eight zones inside the hook callback, and the event type that crosses the ring buffer has no field capable of holding a key code. Measured on real typing data, this discards ' + E.H_key_given_zone.toFixed(2) + ' of ' + E.H_key.toFixed(2) + ' bits per keystroke, which is the information needed to reconstruct text.'));
add(P(`**RQ2 — How much identity does the zone representation retain?** On 590 real typists, a simple scaled-Manhattan detector on zone features reached a mean EER of ${pct(Z['1'][0])} per 35-keystroke window, falling to ${pct(Z['3'][0])} and ${pct(Z['5'][0])} as three and five windows were combined, which is better than a comparable key-level detector on the same data. Zone dwell times carry most of the signal.`));
add(P('**RQ3 — What makes an automated lock safe for the owner?** The v0.2 incident showed that a lock response needs explicit bounds independent of model accuracy: protection must be opt-in and confirmed by the owner, every lock must pass through one rate-limited gate, the owner must get a grace period after unlocking, locking must pause when step-up is unavailable, and an emergency off switch must always exist.'));
add(P('Beyond the research questions, the project delivered installable software (a single-file Windows installer and a macOS build pipeline), an encrypted local vault, an authenticated IPC channel, a dashboard, and an evaluation harness that lets future work measure accuracy on any keystroke dataset with the deployed extractor. Potential applications include protecting shared workstations in offices and laboratories, adding a passive second factor to remote-work laptops, and supplying trust signals to zero-trust access policies {nist207}.'));
add(section('Limitations and Future Works'));
add(P('The following limitations apply to the results reported here:'));
add(...bullets([
  '**End-to-end accuracy not measured.** The real-data evaluation measured the zone representation with a simple detector under short enrolment. The deployed Stage-2 and Stage-3 models, the EWMA trust score and the strike engine were not evaluated on real users, because the public dataset provides about 700 keystrokes per person and no mouse or application data.',
  '**Single-person field trial.** Behaviour on physical Windows and macOS machines has been observed only on the developer\'s device; hook stability under load, UI Automation coverage across applications and macOS permission flows need wider testing.',
  '**Untrained embedding.** The Stage-3 sequence model is implemented and loads ONNX models, but has only been exercised with a smoke-test model.',
  '**Unsigned binaries.** Installers are not code-signed or notarised, so users see SmartScreen and Gatekeeper warnings.',
  '**Conservative safety rules reduce protection.** An impostor who triggers three locks in 30 minutes turns protection off; this is an intentional trade-off.',
]));
add(P('Future work should: (1) run a consenting multi-session study with natural keyboard and mouse use (for example 20–30 participants over two weeks), reporting false locks per hour and time-to-lock with the existing `evaluate` command and following ISO/IEC 19795-1 reporting practice {iso19795}; (2) train the contrastive embedding on that data and compare it with the Isolation Forest/LOF ensemble; (3) evaluate long-session datasets such as the Buffalo dataset {sun16} to test the error-recovery features under natural typing; (4) assess accessibility with users who have motor impairments; (5) obtain code-signing and notarisation; and (6) add an enterprise mode that reports trust to a zero-trust policy engine instead of locking locally {nist207}.'));

// ================================================================= FRONT MATTER
const SUP = 'Dr. Md. Hasanul Ferdaus';
const SUP_DES = 'Assistant Professor';
const CHAIR = 'Dr. Maheen Islam';
const CHAIR_DES = 'Associate Professor and Chairperson';
const DATE = 'November 29, 2026';
const NB = t => t.replace(/-/g, '\u2011');
const STUDENTS = [{ name: 'Amit Datta', id: NB('2022-2-60-002') }, { name: 'Dina Mandol', id: NB('2023-1-60-153') }, { name: 'Abid Hossain Asif', id: NB('2022-1-60-042') }];
const TITLE = 'Cadence Guard: Continuous Authentication for Web Sessions Using Behavioral Biometrics and Zero Trust Controls';
const cover = [
  ...blank(2),
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 600 }, children: [new TextRun({ text: TITLE, font: FONT, size: 40, bold: true })] }),
  ...STUDENTS.map(x => [x.name, x.id]).flatMap(([n, id]) => [
    new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 40 }, children: runs(n, { size: 26, bold: true }) }),
    new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 280 }, children: runs('ID: ' + id, { size: 22, bold: true }) }),
  ]),
  ...blank(1),
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 0 }, children: runs('The capstone project report submitted in partial fulfillment of the requirements for the degree of Bachelor of Science in Computer Science and Engineering', { size: 24, bold: true }) }),
  ...blank(1),
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 200, after: 200 }, children: [new ImageRun({ type: 'jpg', data: fs.readFileSync(FIG + 'ewu_logo.jpeg'), transformation: { width: 130, height: 90 }, altText: { title: 'East West University logo', description: 'East West University logo', name: 'logo' } })] }),
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 0 }, children: runs('Department of Computer Science and Engineering', { size: 24, bold: true }) }),
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 0 }, children: runs('East West University', { size: 24, bold: true }) }),
  new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 240 }, children: runs('Dhaka-1212, Bangladesh', { size: 24, bold: true }) }),
  new Paragraph({ alignment: AlignmentType.CENTER, children: runs(DATE, { size: 24, bold: true }) }),
];
const sigTable = (rows) => new Table({
  width: { size: W, type: WidthType.DXA }, columnWidths: [W / 2, W / 2],
  borders: { top: { style: BorderStyle.NONE, size: 0, color: 'FFFFFF' }, bottom: { style: BorderStyle.NONE, size: 0, color: 'FFFFFF' }, left: { style: BorderStyle.NONE, size: 0, color: 'FFFFFF' }, right: { style: BorderStyle.NONE, size: 0, color: 'FFFFFF' }, insideHorizontal: { style: BorderStyle.NONE, size: 0, color: 'FFFFFF' }, insideVertical: { style: BorderStyle.NONE, size: 0, color: 'FFFFFF' } },
  rows: rows.map(r => new TableRow({ children: r.map(c => new TableCell({ width: { size: W / 2, type: WidthType.DXA }, children: c.map(t => new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 40 }, children: runs(t, { size: 22 }) })) })) })),
});
const declaration = [
  fmTitle('Declaration'),
  P('We, **Amit Datta**, **Dina Mandol** and **Abid Hossain Asif**, hereby declare that the work presented in this capstone project report is the outcome of the investigation performed by us under the supervision of **' + SUP + '**, ' + SUP_DES + ', Department of Computer Science and Engineering, East West University. We also declare that no part of this project has been or is being submitted elsewhere for the award of any degree or diploma, except for publication.'),
  ...blank(2),
  sigTable([
    [['Countersigned'], ['Signature']],
    [['', '', '.................................', '(' + SUP + ')', '**Supervisor**'], ['', '', '.................................', `(${STUDENTS[0].name}, ${STUDENTS[0].id})`]],
    [[''], ['', '.................................', `(${STUDENTS[1].name}, ${STUDENTS[1].id})`]],
    [[''], ['', '.................................', `(${STUDENTS[2].name}, ${STUDENTS[2].id})`]],
  ]),
];
const acceptance = [
  fmTitle('Letter of Acceptance'),
  P('The capstone project report entitled “' + TITLE + '” is submitted by ' + STUDENTS.map(x => `${x.name} (ID: ${x.id})`).slice(0, 2).join(', ') + ' and ' + `${STUDENTS[2].name} (ID: ${STUDENTS[2].id})` + ' to the Department of Computer Science and Engineering, East West University, Dhaka, Bangladesh, and is accepted for the partial fulfillment of the requirement for the degree of Bachelor of Science in Computer Science and Engineering on ' + DATE + '.'),
  ...blank(1),
  P('**Board of Examiners**', { align: AlignmentType.LEFT }),
  ...blank(2),
  P('1.  ....................................................................................................', { align: AlignmentType.LEFT, after: 0 }),
  P('**' + SUP + '**  (Supervisor)', { align: AlignmentType.LEFT, after: 0, line: 276 }),
  P(SUP_DES, { align: AlignmentType.LEFT, after: 0, line: 276 }),
  P('Department of Computer Science and Engineering', { align: AlignmentType.LEFT, after: 0, line: 276 }),
  P('East West University', { align: AlignmentType.LEFT, line: 276 }),
  ...blank(2),
  P('2.  ....................................................................................................', { align: AlignmentType.LEFT, after: 0 }),
  P('**' + CHAIR + '**  (Chairperson)', { align: AlignmentType.LEFT, after: 0, line: 276 }),
  P(CHAIR_DES, { align: AlignmentType.LEFT, after: 0, line: 276 }),
  P('Department of Computer Science and Engineering', { align: AlignmentType.LEFT, after: 0, line: 276 }),
  P('East West University', { align: AlignmentType.LEFT, line: 276 }),
];
const abstractText = [
  `Desktop computers verify who their user is only once, at sign-in, so an unlocked, unattended session, together with every signed-in web session in its browser, can be used by anyone with the owner's privileges. Behavioural biometrics can verify identity continuously from how a person types and uses the mouse, but deployed keystroke systems record which keys are pressed, making them functionally keyloggers, and the risk that an automated response locks out the legitimate owner is rarely addressed. This project asks whether continuous authentication can be engineered so that text capture is structurally impossible, how much identity such a privacy-preserving representation retains on real typists, and what safeguards make an automated lock safe for the owner.`,
  `Following a design-research approach, we built Cadence Guard, a cross-platform (Windows and macOS) service written mainly in Rust. Inside the operating-system hook, each key is reduced to one of eight keyboard zones and the key code is discarded. A 56-feature window model covers keystroke dynamics, mouse kinematics, error recovery and application cadence, conditioned on an eight-slot time-of-day context. Learning is on-device and phased, from Isolation Forest and Local Outlier Factor to a neural sequence embedding, and evidence is smoothed into an exponentially weighted trust score with graded responses. Data is stored in an encrypted vault, and processes communicate over a Noise-protocol channel. The system was verified with 55 automated tests and evaluated on 590 real typists from the public 136M Keystrokes dataset using the system's own feature extractor.`,
  `On real data, the zone representation discards ${E.H_key_given_zone.toFixed(2)} of ${E.H_key.toFixed(2)} bits of key information per keystroke, yet a scaled-Manhattan detector reached a mean equal error rate of ${pct(Z['1'][0])} per 35-keystroke window, ${pct(Z['5'][0])} when five windows were combined, outperforming a comparable key-level detector (${pct(KL['1'][0])} and ${pct(KL['5'][0])}). A field trial of version 0.2 locked the developer out repeatedly and triggered a BitLocker recovery prompt; root-cause analysis led to a safety-gated design in version 0.3 with opt-in protection, a single rate-limited lock gate, an unlock grace period and an emergency off switch.`,
  `Because it verifies the person behind the desktop session, the system protects all web sessions on the device under zero-trust principles of continuous verification and graded response. We conclude that privacy-preserving continuous authentication is feasible without sacrificing short-window discriminability, and that the safety of the response must be engineered independently of model accuracy. The work offers a reusable architecture and evaluation harness for researchers, and a model for deploying behavioural monitoring without enabling surveillance of what users write. End-to-end accuracy with natural keyboard and mouse use remains to be measured in a consenting multi-session study.`,
];
const abstract = [fmTitle('Abstract'), ...abstractText.map(t => P(t))];
const ack = [
  fmTitle('Acknowledgments'),
  P('As it is true for everyone, we have also arrived at this point of achieving a goal in our lives through various interactions with and help from others.'),
  P('First of all, we would like to express our deepest gratitude to the Almighty for His blessings on us. Next, our special thanks go to our supervisor, **' + SUP + '**, who gave us this opportunity, guided us at every stage of the project and helped us turn a difficult failure into the most valuable lesson of this work. His encouragement, comments and suggestions shaped both the system and this report.'),
  P('We thank the Department of Computer Science and Engineering, East West University, for the facilities and support provided throughout our undergraduate study, and the authors of the 136M Keystrokes dataset for making their data available for research.'),
  P('Last but not the least, we would like to thank our parents for their unending support, encouragement and prayers, and the many friends who supported us directly or indirectly during this project.'),
  ...blank(1),
  ...STUDENTS.flatMap(x => [P(x.name, { align: AlignmentType.RIGHT, after: 0 }), P(DATE, { align: AlignmentType.RIGHT, after: 200 })]),
];

// lists with page numbers (pass 2) ------------------------------------------
const pg = key => (PAGES[key] !== undefined ? String(PAGES[key]) : '00');
const leaderLine = (text, key, o = {}) => new Paragraph({
  spacing: { after: o.after ?? 60, line: 276, before: o.before ?? 0 }, indent: { left: o.indent || 0, right: 400 },
  tabStops: [{ type: TabStopType.RIGHT, position: W, leader: 'dot' }],
  children: [...runs(text, { size: 22, bold: o.bold }), new TextRun({ text: '\t' + pg(key), font: FONT, size: 22, bold: o.bold })],
});
const FM_KEYS = ['Declaration', 'Letter of Acceptance', 'Abstract', 'Acknowledgments', 'Table of Contents', 'List of Figures', 'List of Tables', 'List of Algorithms', 'List of Acronyms', 'List of Notations'];
function buildToc() {
  const out = [fmTitle('Table of Contents')];
  FM_KEYS.forEach(k => out.push(leaderLine(k, 'FM:' + k, { bold: true })));
  TOC.forEach(t => out.push(leaderLine(t.text, t.key, { bold: t.level === 0, indent: t.level * 400, before: t.level === 0 ? 160 : 0 })));
  out.push(leaderLine('Bibliography', 'BIB', { bold: true, before: 160 }));
  out.push(leaderLine('Appendix A   Mapping of Course and Program Outcomes', 'APPA', { bold: true }));
  out.push(leaderLine('Appendix B   List of Publications', 'APPB', { bold: true }));
  out.push(leaderLine('Appendix C   Deliverables, Installation and Command Reference', 'APPC', { bold: true }));
  return out;
}
const lof = () => [fmTitle('List of Figures'), ...FIGS.map(f => leaderLine(`${f.id}    ${f.caption.replace(/\*|`/g, '')}`, f.key))];
const lot = () => [fmTitle('List of Tables'), ...TABS.map(f => leaderLine(`${f.id}    ${f.caption.replace(/\*|`/g, '')}`, f.key))];
const loa = () => [fmTitle('List of Algorithms'), ...ALGS.map(f => leaderLine(`${f.id}    ${f.caption}`, f.key))];
const twoCol = (rows, w1 = 2000) => new Table({
  width: { size: W, type: WidthType.DXA }, columnWidths: [w1, W - w1],
  borders: Object.fromEntries(['top', 'bottom', 'left', 'right', 'insideHorizontal', 'insideVertical'].map(k => [k, { style: BorderStyle.NONE, size: 0, color: 'FFFFFF' }])),
  rows: rows.map(([a, b]) => new TableRow({ children: [new TableCell({ width: { size: w1, type: WidthType.DXA }, children: [new Paragraph({ spacing: { after: 40 }, children: runs(a, { size: 22 }) })] }), new TableCell({ width: { size: W - w1, type: WidthType.DXA }, children: [new Paragraph({ spacing: { after: 40 }, children: runs(b, { size: 22 }) })] })] })),
});
const acronyms = [fmTitle('List of Acronyms'), twoCol([
  ['AES', 'Advanced Encryption Standard'], ['AUC', 'Area Under the (ROC) Curve'], ['Bi-GRU', 'Bidirectional Gated Recurrent Unit'], ['CI', 'Continuous Integration'],
  ['CNN', 'Convolutional Neural Network'], ['CPU', 'Central Processing Unit'], ['DPAPI', 'Data Protection Application Programming Interface (Windows)'], ['EER', 'Equal Error Rate'],
  ['EWMA', 'Exponentially Weighted Moving Average'], ['FAR', 'False Acceptance Rate'], ['FRR', 'False Rejection Rate'], ['HMAC', 'Hash-based Message Authentication Code'],
  ['IF', 'Isolation Forest'], ['IPC', 'Inter-Process Communication'], ['LOF', 'Local Outlier Factor'], ['MAD', 'Mean Absolute Deviation'],
  ['NIST', 'National Institute of Standards and Technology'], ['ONNX', 'Open Neural Network Exchange'], ['OTP', 'One-Time Password'], ['RSS', 'Resident Set Size'],
  ['SPSC', 'Single-Producer Single-Consumer'], ['UI', 'User Interface'], ['VK', 'Virtual-Key (code)'],
])];
const notations = [fmTitle('List of Notations'), twoCol([
  ['Tₜ', 'Trust score after window t (0–100)'], ['Sₜ', 'Owner similarity of window t (0–1)'], ['αₜ', 'Evidence-dependent EWMA gain'], ['kₜ, mₜ', 'Keystrokes and mouse events in window t'],
  ['wᵢ(h)', 'Weight of time slot i at hour h'], ['dᵢ(h)', 'Circular distance from hour h to the centre of slot i'], ['σ', 'Width of the Gaussian slot kernel (1.5 h)'],
  ['μⱼ, σⱼ', 'Per-feature median and mean absolute deviation of enrolment windows'], ['s(x)', 'Scaled-Manhattan anomaly score of window x'], ['J', 'Set of features present in a window'],
  ['H(·)', 'Shannon entropy in bits'], ['k', 'Number of consecutive windows combined'],
])];

// ================================================================= BACK MATTER
const bibliography = () => [
  new Paragraph({ heading: HeadingLevel.HEADING_1, alignment: AlignmentType.RIGHT, pageBreakBefore: true, children: [new TextRun({ text: 'Bibliography', font: FONT, size: 34, bold: true })], spacing: { before: 240, after: 360 }, border: { top: { style: BorderStyle.SINGLE, size: 12, color: '000000', space: 8 } } }),
  ...order.map((k, i) => {
    const parts = REF[k].split(/(<i>.*?<\/i>)/);
    return new Paragraph({ spacing: { after: 100, line: 276 }, indent: { left: 600, hanging: 600 }, alignment: AlignmentType.LEFT,
      children: [new TextRun({ text: `[${i + 1}]\t`, font: FONT, size: 22 }), ...parts.filter(Boolean).map(p => new TextRun({ text: p.replace(/<\/?i>/g, ''), italics: p.startsWith('<i>'), font: FONT, size: 22 }))],
      tabStops: [{ type: TabStopType.LEFT, position: 600 }] });
  }),
];
function appendixHead(letter, title) {
  return [
    new Paragraph({ children: [new TextRun({ text: `Appendix ${letter}`, font: FONT, size: 32, bold: true })], pageBreakBefore: true, spacing: { before: 600, after: 120 } }),
    new Paragraph({ heading: HeadingLevel.HEADING_1, alignment: AlignmentType.RIGHT, children: [new TextRun({ text: title, font: FONT, size: 41, bold: true })], spacing: { after: 400 }, border: { bottom: { style: BorderStyle.SINGLE, size: 8, color: '000000', space: 6 } } }),
  ];
}
const appA = () => {
  chap = 'A'; figN = {}; tabN = {};
  const out = [...appendixHead('A', 'Mapping of Course and Program Outcomes')];
  out.push(new Paragraph({ children: runs('CSE400-C', { size: 28, bold: true }), spacing: { after: 120 } }));
  out.push(new Paragraph({ children: runs('Program Outcomes:', { size: 24, bold: true }), spacing: { after: 100 } }));
  [
    ['PO7 (Environment and Sustainability)', 'Sections 4.4.2: on-device processing, negligible runtime footprint, no additional hardware or data-centre load; societal impact on shared computers and protection against misuse as a surveillance tool.'],
    ['PO8 (Ethics)', 'Sections 3.2.5 and 4.4.3: privacy enforced structurally and measured, opt-in protection, dataset licence compliance, full disclosure of the v0.2 failure, ACM Code of Ethics, GDPR and ISO/IEC 24745.'],
    ['PO9 (Individual Work and Teamwork)', 'Section 4.4.5: work packages with defined interfaces, rotating integration lead, weekly integration reviews.'],
    ['PO10 (Communication)', 'This report (structured to the EWU template, with figures, tables, algorithms and IEEE references), the dashboard documentation and the final presentation.'],
    ['PO11 (Project Management and Finance)', 'Section 4.4.4: iterative life cycle with three releases, schedule (Figure 4.5), cost estimate (Table 4.6) and reflection on the life-cycle choice.'],
    ['PO12 (Life-Long Learning)', 'Section 4.4.6: self-directed learning of Rust, OS input APIs, Noise, SQLCipher, ONNX and cross-compilation from primary sources; learning from failure.'],
  ].forEach(([a, b]) => out.push(P(`**${a}:** ${b}`, { line: 300 })));
  out.push(...table('Mapping of course outcomes to knowledge profiles (K), engineering problems (EP) and complex engineering activities (EA).',
    ['CO', 'Details', 'Knowledge Profile (K)', 'Engineering Problem (EP) / Activity (EA)'],
    [
      ['CO7', 'Assess and address the sustainability and impact of the capstone project in societal and environmental contexts', '**K7 (Comprehension of engineering in society):** societal benefit for shared computers, surveillance risk eliminated by design, owner-lockout harm and accessibility (4.4.1–4.4.2); energy and e-waste impact (4.4.2).', '**EP2:** conflicting requirements — privacy vs. accuracy, security vs. availability (1.2, 4.4.1). **EP5:** no standard covers continuous behavioural desktop authentication; ISO/IEC 19795-1 used for metrics, safety rules derived from the incident. **EP6:** stakeholders — owners, IT administrators, employers, users with motor impairments, regulators — with conflicting needs (4.4.2).'],
      ['CO8', 'Apply professional and engineering ethical principles and practices for the implementation of the capstone project', '**K7:** ethics and professional responsibility — ACM Code of Ethics, GDPR special-category data, ISO/IEC 24745, honest reporting of failure, dataset licence compliance (3.2.5, 4.4.3).', '—'],
      ['CO9', 'Work effectively as an individual and a team member for successful completion of the capstone project', '—', '—'],
      ['CO10', 'Write effective reports and design documentation, and make effective presentations of the outcome of the capstone project', '—', '**EA1 (Range of resources):** people (team, supervisor), information (public dataset, literature, API documentation), technologies (Rust, Tauri, ONNX, SQLCipher, CI). **EA2 (Level of interaction):** resolving interacting issues across OS hooks, ML, cryptography and safety (4.4.1). **EA3 (Innovation):** eight-zone privacy boundary measured by entropy; safety-gated response. **EA4 (Consequences):** lockout harm and surveillance risk analysed and mitigated. **EA5 (Familiarity):** problems outside existing codes of practice (BitLocker interaction, hook time-outs).'],
      ['CO11', 'Conduct economic analysis and cost estimation; and apply appropriate project management processes in the development life cycle of the capstone project', '—', '—'],
      ['CO12', 'Prepare to take part in independent and life-long learning for adapting emerging technologies for the solution of complex computer science and engineering problems', '—', '—'],
    ], [700, 2400, 2900, 3354], { size: 18 }));
  out.push(...table('Complex engineering problem attributes addressed (EP1–EP7).',
    ['Attribute', 'How it is addressed in this project'],
    [
      ['EP1 Depth of knowledge', 'Requires K3 (statistics, signal processing), K4 (biometrics, anomaly detection), K5 (system design), K6 (OS APIs, packaging) and K8 (research literature, Chapter 2).'],
      ['EP2 Conflicting requirements', 'Privacy vs. accuracy, responsiveness vs. false alarms, security vs. availability, capability vs. platform limits (Section 1.2).'],
      ['EP3 Depth of analysis', 'Original models: zone representation with speed normalisation, Gaussian circadian weighting (Eq. 3.1), evidence-weighted EWMA trust (Eqs. 3.2–3.3), safety gate (Algorithm 3.1).'],
      ['EP4 Infrequent issues', 'Silent removal of slow hooks, keyboard-layout changes appearing as new hardware, BitLocker recovery after repeated sign-ins.'],
      ['EP5 Applicable codes', 'Beyond existing standards; ISO/IEC 19795-1 and 24745, NIST SP 800-63B and 800-207 applied where relevant.'],
      ['EP6 Stakeholders', 'Owners, administrators, employers, users with disabilities and regulators (Section 4.4.2).'],
      ['EP7 Interdependence', 'Capture, features, context, models, trust, strikes, vault, IPC, UI and packaging must all work together (Figure 3.4).'],
    ], [2400, 6954], { size: 19 }));
  return out;
};
const appB = () => [...appendixHead('B', 'List of Publications'),
  new Paragraph({ children: runs('International Journal Papers (Scopus/WoS/SCI-indexed)', { bold: true }), spacing: { after: 100 } }), P('None at the time of submission.'),
  new Paragraph({ children: runs('International Conference Papers (Proceedings/Lecture Notes)', { bold: true }), spacing: { before: 200, after: 100 } }), P('None at the time of submission.'),
];
const appC = () => { chap = 'C'; tabN = {}; return [...appendixHead('C', 'Deliverables, Installation and Command Reference'),
  ...table('Project deliverables and their locations in the source tree.', ['Deliverable', 'Location'], [
    ['Capture hooks and zone mapping', '`crates/cadence-platform/src/hooks/`, `crates/cadence-core/src/zones.rs`'],
    ['Feature extraction and context engine', '`crates/cadence-core/src/ml/{features,context}.rs`'],
    ['Anomaly models and trust engine', '`crates/cadence-core/src/ml/{anomaly,trust_engine}.rs`, `crates/cadenced/src/ml/onnx.rs`, `tools/train_embedding.py`'],
    ['Strike engine, one-time codes and vault', '`crates/cadence-core/src/security/`, `crates/cadenced/src/security/`'],
    ['Service, agent and IPC', '`crates/cadenced/src/runtime/`, `crates/cadence-core/src/ipc/`'],
    ['Dashboard and packaging', '`ui/`, `installer/`, `packaging/{windows,macos}/`, `.github/workflows/ci.yml`'],
    ['Evaluation', '`crates/cadence-core/src/ml/{replay,eval}.rs`; real-data scripts in `tools/`'],
  ], [3200, 6154], { size: 19 }),
  P('**Windows:** run `CadenceGuard-Windows-x64.exe` and accept the administrator prompt; the installer registers the service and agent and starts in monitor-only mode. **macOS:** on a Mac with Xcode command-line tools, Rust and Node.js, run `packaging/macos/build-dmg.sh`, open the `.dmg`, run *Install Cadence Guard.command* and grant Input Monitoring in System Settings.'),
  ...table('Command-line reference of the cadenced binary.', ['Command', 'Purpose'], [
    ['`cadenced service` / `agent`', 'Run the privileged service or the per-session agent'],
    ['`cadenced install` / `uninstall`', 'Register or remove the service and agent'],
    ['`cadenced disable` / `enable`', 'Emergency off switch for locking'],
    ['`cadenced replay DATA.csv OUT_DIR …`', 'Feed a recorded keystroke dataset through the live zone mapping and extractor'],
    ['`cadenced evaluate --all DIR`', 'Per-owner EER, false locks per hour and time-to-lock from exported windows'],
    ['`cadenced export-training-data` / `retrain`', 'Export windows for embedding training; rebuild models'],
    ['`cadenced selftest` / `version`', 'Check OS integrations; print version'],
  ], [3800, 5554], { size: 19 }),
]; };

// ================================================================= ASSEMBLE
const bib = bibliography(); const aA = appA(); const aB = appB(); const aC = appC();
const fmBody = [...declaration, ...acceptance, ...abstract, ...ack, ...buildToc(), ...lof(), ...lot(), ...loa(), ...acronyms, ...notations];
const footer = new Footer({ children: [new Paragraph({ alignment: AlignmentType.CENTER, children: [new TextRun({ children: [PageNumber.CURRENT], font: FONT, size: 22 })] })] });
const page = { size: { width: 11906, height: 16838 }, margin: { top: 1418, bottom: 1247, left: 1134, right: 1418 } };

const doc = new Document({
  creator: 'Amit Datta, Dina Mandol, Abid Hossain Asif', title: TITLE, description: 'CSE400C Capstone Project Report',
  styles: {
    default: { document: { run: { font: FONT, size: BODY } } },
    paragraphStyles: [
      { id: 'Heading1', name: 'Heading 1', basedOn: 'Normal', next: 'Normal', quickFormat: true, run: { font: FONT, size: 41, bold: true }, paragraph: { spacing: { before: 240, after: 240 }, outlineLevel: 0, keepNext: true } },
      { id: 'Heading2', name: 'Heading 2', basedOn: 'Normal', next: 'Normal', quickFormat: true, run: { font: FONT, size: 28, bold: true }, paragraph: { spacing: { before: 280, after: 140 }, outlineLevel: 1, keepNext: true } },
      { id: 'Heading3', name: 'Heading 3', basedOn: 'Normal', next: 'Normal', quickFormat: true, run: { font: FONT, size: 24, bold: true }, paragraph: { spacing: { before: 200, after: 100 }, outlineLevel: 2, keepNext: true } },
    ],
  },
  numbering: { config: [
    { reference: 'bul', levels: [{ level: 0, format: LevelFormat.BULLET, text: '•', alignment: AlignmentType.LEFT, style: { paragraph: { indent: { left: 540, hanging: 300 } } } }] },
    ...NUMREFS.map(r => ({ reference: r, levels: [{ level: 0, format: LevelFormat.DECIMAL, text: '%1.', alignment: AlignmentType.LEFT, style: { paragraph: { indent: { left: 540, hanging: 360 } } } }] })),
  ] },
  sections: [
    { properties: { page }, children: cover },
    { properties: { page: { ...page, pageNumbers: { start: 1, formatType: NumberFormat.LOWER_ROMAN } }, type: SectionType.NEXT_PAGE }, footers: { default: footer }, children: fmBody },
    { properties: { page: { ...page, pageNumbers: { start: 1, formatType: NumberFormat.DECIMAL } }, type: SectionType.NEXT_PAGE }, footers: { default: footer }, children: [...body, ...bib, ...aA, ...aB, ...aC] },
  ],
});
// export markers for page lookup
const markers = {
  FM: FM_KEYS,
  toc: TOC.map(t => ({ key: t.key, text: t.text.replace(/\s+/g, ' ') })),
  figs: FIGS.map(f => ({ key: f.key, text: `Figure ${f.id}:` })),
  tabs: TABS.map(f => ({ key: f.key, text: `Table ${f.id}:` })),
  algs: ALGS.map(f => ({ key: f.key, text: `Algorithm ${f.id}:` })),
  refs: order.length,
};
fs.writeFileSync('/home/claude/rpt/markers.json', JSON.stringify(markers, null, 1));
Packer.toBuffer(doc).then(b => { fs.writeFileSync('/home/claude/rpt/report.docx', b); console.log('written; refs', order.length, 'figs', FIGS.length, 'tabs', TABS.length); });
