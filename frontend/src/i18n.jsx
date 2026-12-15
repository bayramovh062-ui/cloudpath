import { createContext, useContext, useEffect, useState } from "react";

// Central UI strings. `az` must stay byte-for-byte identical to the original
// Azerbaijani UI; `en` is the full English translation. Technical terms
// (IAM, AssumeRole, AWS, JSON, ARN, rule ids) are never translated.
const STR = {
  az: {
    // Layout / header
    "nav.home": "Analiz",
    "nav.qr": "QR-Guard",
    "nav.results": "Nəticələr",
    "nav.aria": "Əsas naviqasiya",
    "lang.label": "Dil",
    "theme.toLight": "İşıqlı rejimə keç",
    "theme.toDark": "Tünd rejimə keç",

    // Shared
    "sev.critical": "Kritik",
    "sev.high": "Yüksək",
    "sev.medium": "Orta",
    "all": "Hamısı",
    "account": "Hesab",
    "severity": "Severity",
    "unknown": "(naməlum)",
    "manualRemediation": "Manual remediation",
    "fixAndVerify": "Düzəlt və yenidən yoxla",
    "copy": "Kopyala",
    "copied": "Kopyalandı",
    "riskScore": "Risk balı",

    // Landing
    "landing.title": "Oğurlanmış girişdən bulud hesabının ələ keçirilməsinə qədər yol",
    "landing.subtitle": "İcazələri lokal backend-də offline analiz edir, düzəliş təklif edir və yolun bağlandığını yenidən yoxlayır.",
    "landing.analyzing": "Analiz edilir...",
    "landing.drop": "IAM JSON faylını bura at",
    "landing.uploadWarning": "Real AWS açarlarını, secret-ləri və ya canlı hesab ixracını YÜKLƏMƏYİN — yalnız sintetik/test məlumatı istifadə edin.",
    "landing.pickFile": "Fayl seç",
    "landing.exportHint": "çıxışı",
    "landing.open": "Aç",
    "landing.samplesAria": "Nümunə ssenarilər",
    "landing.readonly": "Yalnız oxuma rejimi: alət AWS-ə qoşulmur, heç nə dəyişmir; yüklənən məlumat lokal backend tərəfindən analiz edilir və heç yerdə saxlanmır. Test məlumatları sintetikdir.",
    "err.badJson": "Fayl düzgün JSON deyil.",
    "err.backend": "Backend-ə qoşulmaq olmur. `uvicorn api:app --port 8000` işləyir?",
    "err.generic": "Xəta baş verdi",
    "err.report": "Hesabat yaradıla bilmədi.",

    // Dashboard
    "dash.summaryAria": "Xülasə və hücum yolu qrafiki",
    "dash.findings": "Tapıntı",
    "dash.user": "İstifadəçi",
    "dash.role": "Rol",
    "dash.graphTitle": "İcazə və Hücum Yolu Qrafiki",
    "dash.noPath": "Bilinən hücum yolu tapılmadı",
    "dash.pathFound": "Aktiv yüksəlmə yolu aşkarlandı",
    "legend.user": "İstifadəçi",
    "legend.role": "IAM rolu",
    "legend.lambda": "Lambda funksiyası",
    "legend.permission": "İcazə",
    "legend.admin": "Administrator",
    "legend.normal": "Normal əlaqə",
    "legend.attack": "Hücum yolu",
    "dash.findingsAria": "Tapıntılar siyahısı",
    "dash.clearFilters": "Filtrləri təmizlə",
    "dash.findingsCount": "{n} tapıntı",
    "dash.findingsShown": "{shown} / {total} tapıntı göstərilir",
    "dash.creating": "Yaradılır…",
    "dash.exportNoteFiltered": "Hesabat göstərilən tapıntıları ixrac edir (aktiv filtrlər tətbiq olunur).",
    "dash.exportNoteAll": "Hesabat göstərilən tapıntıları ixrac edir (bütün tapıntılar).",
    "dash.clean": "Bu hesabda bilinən yüksəlmə yolu tapılmadı.",
    "dash.emptyFilter": "Bu filtrlərə uyğun tapıntı yoxdur. Filtrləri təmizləyin.",
    "dash.accountGroup": "Hesab:",
    "dash.fix": "Düzəliş:",
    "dash.replay": "Hücumu təkrar göstər",
    "dash.policy": "Guardrail siyasəti",
    "dash.manualNote": "Manual remediation: avtomatik Deny ilə bağlanmır, konfiqurasiya dəyişilməlidir.",

    // Replay
    "replay.title": "Hücum Yolunun Addım-Addım Təkrarı",
    "replay.activeStep": "Aktiv addım: {step} / {total}",
    "replay.stepText": "Addım {step}/{total}: {text}",
    "replay.back": "Əvvələ qayıt",
    "replay.pause": "Dayandır",
    "replay.resume": "Davam et",
    "replay.next": "Növbəti addım",
    "replay.speedAria": "Təkrar sürəti",
    "step.can_update_code": "Kod yenilənməsi",
    "step.runs_as": "Rol icrası",
    "step.is_admin": "Admin ələ keçirmə",
    "step.has_permission": "İcazənin istifadəsi",
    "step.passes_role": "Rolun ötürülməsi",
    "step.escalates": "Yüksəlmə",
    "step.can_assume": "Rolun götürülməsi",
    "step.disables_monitoring": "Monitorinqin pozulması",
    "step.has_secret_env": "Həssas mühit dəyişəni",
    "step.public_access": "İctimai giriş",
    "step.imdsv1_enabled": "IMDSv1 aktivdir",
    "replay.manualTitle": "Manual remediation",
    "replay.manualBody": "Bu tapıntı avtomatik Deny siyasəti ilə bağlanmır — əsas konfiqurasiya dəyişilməli və yenidən analiz edilməlidir. Düzəlişdən sonra bu tapıntı yalnız konfiqurasiya həqiqətən dəyişəndə yox olur.",
    "replay.guardrail": "Bu yolu bağlayan guardrail siyasəti",

    // Fixed
    "fixed.allClosed": "{n} hücum yolu bağlandı. Düzəlişdən sonra analiz yenidən işlədildi.",
    "fixed.partial": "{n} yol bağlandı, {left} tapıntı qalır.",
    "fixed.before": "Əvvəl",
    "fixed.after": "Sonra",
    "fixed.compareAria": "Əvvəl və sonra müqayisəsi",
    "fixed.guardrails": "Tətbiq olunan guardrail siyasətləri",
    "fixed.guardrailsAria": "Tətbiq olunan guardrail siyasətləri",
    "fixed.noGuardrails": "Heç bir avtomatik guardrail tətbiq olunmadı — qalan tapıntılar manual remediation tələb edir (əsas konfiqurasiya dəyişilməli və yenidən analiz edilməlidir).",
    "fixed.diff": "Siyasət fərqi (əvvəl → sonra)",
    "fixed.remaining": "Qalan tapıntılar",
    "fixed.remainingAria": "Qalan tapıntılar",
    "fixed.remainingBody": "Bu tapıntılar üçün avtomatik guardrail yaradılmayıb — əsas konfiqurasiya dəyişilməli və yenidən analiz edilməlidir. Guardrail onları bağlamır.",
    "fixed.disclaimer": "Bu müvəqqəti qoruma addımıdır. Daimi həll: icazəni sil və ya dar resursa məhdudlaşdır. Diqqət: açıq Deny qanuni işi (məsələn, CI/deploy prosesini) də dayandıra bilər; tətbiq etməzdən əvvəl hesabın real istifadəsini yoxlayın.",
    "fixed.analyzeAnother": "Başqa fayl analiz et",

    // PolicyDiff
    "diff.added": "Əlavə edildi",
    "diff.removed": "Silindi",
    "diff.changed": "Dəyişdirildi",
    "diff.noDoc": "sənəd yoxdur",
    "diff.none": "Siyasət dəyişikliyi aşkarlanmadı.",

    // QrGuard
    "qr.danger": "Açma! Təhlükəli link",
    "qr.suspicious": "Diqqət! Şübhəli link",
    "qr.safe": "Təhlükə aşkarlanmadı",
    "qr.tabAria": "Giriş üsulu",
    "qr.tabImage": "QR şəkli yüklə",
    "qr.tabLink": "Link yapışdır",
    "qr.offlineNote": "Səhifə açılmır, JavaScript icra edilmir.",
    "qr.datasetNote": "Qeyd: 40 linklik test dəsti sintetikdir və analizin qaydalarını yazan şəxslə eyni şəxs tərəfindən hazırlanıb — bu, müstəqil benchmark deyil və ümumi aşkarlama dəqiqliyinin sübutu sayılmamalıdır.",
    "qr.reading": "Oxunur...",
    "qr.pickImage": "QR kod şəklini seçin",
    "qr.imageHint": "PNG, JPG və ya WEBP, maksimum 5 MB. Şəkil yalnız oxunur, link açılmır.",
    "qr.imageAria": "QR kod şəkli",
    "qr.urlLabel": "QR linki",
    "qr.checking": "Yoxlanır...",
    "qr.check": "Yoxla",
    "qr.resultAria": "Yoxlama nəticəsi",
    "qr.extracted": "Çıxarılan link (zərərsizləşdirilmiş):",
    "qr.checks": "Təhlükəsizlik yoxlamaları",
    "qr.explanation": "Sadə izah",
    "qr.chain": "Yönləndirmə zənciri",
    "qr.oldBackend": "Backend köhnədir: POST /qr/check tapılmadı. uvicorn-u yenidən başladın.",

    // Results
    "res.title": "Qiymətləndirmə nəticələri",
    "res.subtitle": "Sintetik AWS IAM test ssenariləri üzrə ölçmələr. Rəqəmlər hər açılışda analizdən canlı hesablanır.",
    "res.tableTitle": "IAM Ssenari Qiymətləndirməsi",
    "res.colScenario": "Ssenari",
    "res.colPaths": "Tapılan yol",
    "res.colBefore": "Risk balı əvvəl",
    "res.colAfter": "Risk balı sonra",
    "res.colClosed": "Yol bağlandı?",
    "res.colFp": "Yalançı müsbət",
    "res.colMissed": "Buraxılmış",
    "res.clean": "Təmiz",
    "res.yes": "Bəli",
    "res.no": "Xeyr",
    "res.qrTitle": "QR-Guard Yoxlama Nəticələri",
    "res.qrMissing": "QR-Guard modulu hələ qurulmayıb, ona görə test linkləri üzrə nəticə yoxdur. Modul və test seti hazır olanda burada ölçülmüş say görünəcək.",
    "res.honestTitle": "Dürüst qeydlər",
    "res.honest1": "Test məlumatları sintetikdir",
    "res.honest2": "Alət tam offline və yalnız oxuma rejimindədir",
    "res.honest3": "Oxşar alətlər var (PMapper, Prowler, Cloudsplaining)",
    "res.honest4": "Yalançı müsbət və buraxılmış sayı yalnız bilinən sintetik ssenarilər üçün hesablanır",
    "res.howTitle": "Necə işləyir",
    "res.step1t": "İxrac", "res.step1x": "IAM JSON çıxışı",
    "res.step2t": "Analiz", "res.step2x": "Qrafikdə yol axtarışı",
    "res.step3t": "Düzəliş", "res.step3x": "Deny guardrail əlavəsi",
    "res.step4t": "Yenidən yoxlama", "res.step4x": "Yolun bağlanması təsdiqi",
  },

  en: {
    "nav.home": "Analysis",
    "nav.qr": "QR-Guard",
    "nav.results": "Results",
    "nav.aria": "Main navigation",
    "lang.label": "Language",
    "theme.toLight": "Switch to light mode",
    "theme.toDark": "Switch to dark mode",

    "sev.critical": "Critical",
    "sev.high": "High",
    "sev.medium": "Medium",
    "all": "All",
    "account": "Account",
    "severity": "Severity",
    "unknown": "(unknown)",
    "manualRemediation": "Manual remediation",
    "fixAndVerify": "Fix and re-verify",
    "copy": "Copy",
    "copied": "Copied",
    "riskScore": "Risk score",

    "landing.title": "From a stolen credential to full cloud account takeover",
    "landing.subtitle": "Analyses permissions offline on the local backend, suggests a fix, and re-checks that the path is closed.",
    "landing.analyzing": "Analysing...",
    "landing.drop": "Drop the IAM JSON file here",
    "landing.uploadWarning": "Do NOT upload real AWS keys, secrets, or live account exports — use synthetic/test data only.",
    "landing.pickFile": "Choose file",
    "landing.exportHint": "output",
    "landing.open": "Open",
    "landing.samplesAria": "Sample scenarios",
    "landing.readonly": "Read-only mode: the tool never connects to AWS or changes anything; uploaded data is analysed by the local backend and never stored anywhere. Test data is synthetic.",
    "err.badJson": "The file is not valid JSON.",
    "err.backend": "Cannot reach the backend. Is `uvicorn api:app --port 8000` running?",
    "err.generic": "An error occurred",
    "err.report": "The report could not be generated.",

    "dash.summaryAria": "Summary and attack path graph",
    "dash.findings": "Findings",
    "dash.user": "Users",
    "dash.role": "Roles",
    "dash.graphTitle": "Permission & Attack Path Graph",
    "dash.noPath": "No known attack path found",
    "dash.pathFound": "Active privilege-escalation path detected",
    "legend.user": "User",
    "legend.role": "IAM role",
    "legend.lambda": "Lambda function",
    "legend.permission": "Permission",
    "legend.admin": "Administrator",
    "legend.normal": "Normal link",
    "legend.attack": "Attack path",
    "dash.findingsAria": "Findings list",
    "dash.clearFilters": "Clear filters",
    "dash.findingsCount": "{n} findings",
    "dash.findingsShown": "{shown} / {total} findings shown",
    "dash.creating": "Generating…",
    "dash.exportNoteFiltered": "The report exports the findings currently shown (active filters applied).",
    "dash.exportNoteAll": "The report exports the findings currently shown (all findings).",
    "dash.clean": "No known escalation path was found in this account.",
    "dash.emptyFilter": "No findings match these filters. Clear the filters.",
    "dash.accountGroup": "Account:",
    "dash.fix": "Fix:",
    "dash.replay": "Replay the attack",
    "dash.policy": "Guardrail policy",
    "dash.manualNote": "Manual remediation: cannot be closed by an automatic Deny; the configuration must be changed.",

    "replay.title": "Step-by-step replay of the attack path",
    "replay.activeStep": "Active step: {step} / {total}",
    "replay.stepText": "Step {step}/{total}: {text}",
    "replay.back": "Back to start",
    "replay.pause": "Pause",
    "replay.resume": "Resume",
    "replay.next": "Next step",
    "replay.speedAria": "Replay speed",
    "step.can_update_code": "Code update",
    "step.runs_as": "Role execution",
    "step.is_admin": "Admin takeover",
    "step.has_permission": "Permission use",
    "step.passes_role": "Role passing",
    "step.escalates": "Escalation",
    "step.can_assume": "Role assumption",
    "step.disables_monitoring": "Monitoring disabled",
    "step.has_secret_env": "Sensitive env variable",
    "step.public_access": "Public access",
    "step.imdsv1_enabled": "IMDSv1 active",
    "replay.manualTitle": "Manual remediation",
    "replay.manualBody": "This finding cannot be closed by an automatic Deny policy — the underlying configuration must be changed and re-analysed. After remediation this finding only clears once the configuration is actually changed.",
    "replay.guardrail": "Guardrail policy that closes this path",

    "fixed.allClosed": "{n} attack paths closed. Analysis was re-run after the fix.",
    "fixed.partial": "{n} paths closed, {left} findings remain.",
    "fixed.before": "Before",
    "fixed.after": "After",
    "fixed.compareAria": "Before and after comparison",
    "fixed.guardrails": "Applied guardrail policies",
    "fixed.guardrailsAria": "Applied guardrail policies",
    "fixed.noGuardrails": "No automatic guardrail was applied — the remaining findings require manual remediation (the underlying configuration must be changed and re-analysed).",
    "fixed.diff": "Policy diff (before → after)",
    "fixed.remaining": "Remaining findings",
    "fixed.remainingAria": "Remaining findings",
    "fixed.remainingBody": "No automatic guardrail was created for these findings — the underlying configuration must be changed and re-analysed. The guardrails do not close them.",
    "fixed.disclaimer": "This is a temporary protective step. Permanent fix: delete the permission or restrict it to a narrow resource. Note: an open Deny can also break legitimate work (e.g. CI/deploy pipelines); check real account usage before applying.",
    "fixed.analyzeAnother": "Analyse another file",

    "diff.added": "Added",
    "diff.removed": "Removed",
    "diff.changed": "Changed",
    "diff.noDoc": "no document",
    "diff.none": "No policy change detected.",

    "qr.danger": "Do not open! Dangerous link",
    "qr.suspicious": "Careful! Suspicious link",
    "qr.safe": "No threat detected",
    "qr.tabAria": "Input method",
    "qr.tabImage": "Upload QR image",
    "qr.tabLink": "Paste link",
    "qr.offlineNote": "The page is never opened, no JavaScript is executed.",
    "qr.datasetNote": "Note: the 40-link test set is synthetic and was authored by the same person who wrote the analysis rules — it is not an independent benchmark and must not be taken as proof of overall detection accuracy.",
    "qr.reading": "Reading...",
    "qr.pickImage": "Choose a QR code image",
    "qr.imageHint": "PNG, JPG or WEBP, maximum 5 MB. The image is only read; the link is never opened.",
    "qr.imageAria": "QR code image",
    "qr.urlLabel": "QR link",
    "qr.checking": "Checking...",
    "qr.check": "Check",
    "qr.resultAria": "Check result",
    "qr.extracted": "Extracted link (defanged):",
    "qr.checks": "Security checks",
    "qr.explanation": "Plain explanation",
    "qr.chain": "Redirect chain",
    "qr.oldBackend": "The backend is outdated: POST /qr/check was not found. Restart uvicorn.",

    "res.title": "Evaluation results",
    "res.subtitle": "Measurements over synthetic AWS IAM test scenarios. Numbers are computed live from the analysis on every load.",
    "res.tableTitle": "IAM Scenario Evaluation",
    "res.colScenario": "Scenario",
    "res.colPaths": "Paths found",
    "res.colBefore": "Risk score before",
    "res.colAfter": "Risk score after",
    "res.colClosed": "Path closed?",
    "res.colFp": "False positives",
    "res.colMissed": "Missed",
    "res.clean": "Clean",
    "res.yes": "Yes",
    "res.no": "No",
    "res.qrTitle": "QR-Guard Check Results",
    "res.qrMissing": "The QR-Guard module is not set up yet, so there are no results for the test links. Once the module and test set are ready, measured counts will appear here.",
    "res.honestTitle": "Honest notes",
    "res.honest1": "Test data is synthetic",
    "res.honest2": "The tool is fully offline and read-only",
    "res.honest3": "Similar tools exist (PMapper, Prowler, Cloudsplaining)",
    "res.honest4": "False-positive and missed counts are computed only for the known synthetic scenarios",
    "res.howTitle": "How it works",
    "res.step1t": "Export", "res.step1x": "IAM JSON export",
    "res.step2t": "Analysis", "res.step2x": "Path search on the graph",
    "res.step3t": "Fix", "res.step3x": "Deny guardrail added",
    "res.step4t": "Re-verification", "res.step4x": "Path closure confirmed",
  },
};

export function translate(lang, key, vars) {
  let s = STR[lang]?.[key] ?? STR.az[key] ?? key;
  if (vars) for (const [k, v] of Object.entries(vars)) s = s.replaceAll(`{${k}}`, v);
  return s;
}

let _lang = "az";
export function currentLang() {
  return _lang;
}

const Ctx = createContext(null);
export const usePrefs = () => useContext(Ctx);

function read(key, fallback) {
  try {
    return localStorage.getItem(key) ?? fallback;
  } catch {
    return fallback;
  }
}

export function PrefsProvider({ children }) {
  const [lang, setLangState] = useState(() => read("cp_lang", "az"));
  const [theme, setThemeState] = useState(() => read("cp_theme", "dark"));

  const setLang = (l) => {
    const v = l === "en" ? "en" : "az";
    _lang = v;
    setLangState(v);
    try { localStorage.setItem("cp_lang", v); } catch {}
  };
  const setTheme = (t) => {
    const v = t === "light" ? "light" : "dark";
    setThemeState(v);
    try { localStorage.setItem("cp_theme", v); } catch {}
  };

  // Keep module-level lang in sync before first render effects run.
  _lang = lang;

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    document.documentElement.lang = lang;
    document.documentElement.style.colorScheme = theme;
  }, [theme, lang]);

  const t = (key, vars) => translate(lang, key, vars);

  return (
    <Ctx.Provider value={{ lang, setLang, theme, setTheme, t }}>
      {children}
    </Ctx.Provider>
  );
}
