# CloudPath: plan (yenilənmiş, 29 noyabr 2026)

Müsabiqə: BEU Kiberinnovasiya. Qeydiyyat 5 dekabr, təqdim 14 dekabr, final 16 dekabr. Fərdi iştirak. Məqsəd: yer tutmaq.

## Strategiya

Bazarda oxşar alətlər var (Prowler, PMapper, Cloudsplaining, cloud-audit və s.), buna görə "ilk" və ya "analoqu yoxdur" demirik. Qalib gətirə biləcək şey **demo keyfiyyəti və aydın hekayədir**:

1. Hücum zənciri giriş mərhələsi ilə birlikdə: QR fişinq → oğurlanmış giriş → bulud icazələri ilə admin olmaq.
2. Düzəlişdən sonra yenidən yoxlama: düzəliş tətbiq olunur, eyni analiz işlədilir, yol yoxa çıxır, risk balı düşür.
3. Interaktiv hücum təkrarı (qrafda animasiya) və "Düzəlt" düyməsi.
4. Offline və təhlükəsiz: yalnız ixrac edilmiş JSON, canlı açar yoxdur.
5. Azərbaycan dilində, texniki olmayan adama başa düşülən izah.

## Vəziyyət (14 dekabr 2026)

- [x] Struktur, README, .gitignore, pytest
- [x] IAM parser (user/group/role, inline + managed, trust, Lambda–rol əlaqəsi; NotAction/NotResource dəstəyi)
- [x] Hücum qrafı (networkx)
- [x] 16 qayda: 2 Lambda, PASSROLE-LAMBDA, PASSROLE-EC2, CLOUDTRAIL-EVASION, LAMBDA-ENV-SECRETS, S3-PUBLIC-BUCKET, EC2-IMDSV1 (3-ü manual), ASSUME-ROLE-CHAIN, 7 data-driven IAM qaydası
- [x] Düzəliş generatoru (açıq Deny siyasəti), düzəlişi tətbiq edib yenidən yoxlama (`fixes.verify`), risk balı + `risk_score_note`
- [x] Sintetik ssenarilər A–O və 149 test
- [x] CLI: `python -m cloudpath.analyze <json> [--verify]`
- [x] FastAPI: `/analyze`, `/verify`, `/samples`, `/results`, `/qr/check`, `/qr/decode`; CORS, `ALLOW_LIVE`
- [x] Frontend (React + Cytoscape.js): JSON yüklə, qraf, tapıntı kartları, "Düzəlt", əvvəl/sonra, hücum təkrarı animasiyası, filtr/qruplaşdırma, JSON+MD hesabat, siyasət fərqi, özünü hosting edən şriftlər (tam offline) — brauzerdə yoxlanıb
- [x] QR-Guard: QR oxuma, link çıxarma, açmadan yoxlama, Azərbaycan dilində izah, 40 linklik test seti
- [x] Sənədlər: `docs/DEMO_SCRIPT.md`, `docs/RESULTS.md`, `docs/CloudPath_Project_Document.docx`, `docs/CloudPath_Presentation.pptx` (generator: `docs/build_documents.py`), `docs/VIDEO_STORYBOARD.md`
- [ ] Demo video (manual yazı, storyboard hazır), real IAM ixracı ilə yoxlama, rəsmi DOCX şablonu
- [x] ASSUME-ROLE-CHAIN qaydası (Phase C): User → Deploy Role → Lambda → Admin Role zənciri, müsbət/neqativ fixture-lər, verify sübutu
- [x] QR-Guard sərtləşdirməsi (Phase D): DNS pinning (rebinding qoruması), Host/SNI qorunması, redirect yenidən yoxlaması, ALLOW_LIVE susmaya görə sönülü
- [x] Phase E: gözlənilən nəticələr fixture `_meta.expected_findings`-ə köçürüldü; CloudSplaining 0.9.1 real müqayisəsi (`docs/comparison/`); PMapper və real IAM ixracı icazə/hesab olmadığı üçün pending
- [x] Phase F: 5 yeni qayda — PASSROLE-EC2, CLOUDTRAIL-EVASION, LAMBDA-ENV-SECRETS, S3-PUBLIC-BUCKET, EC2-IMDSV1; son üçü manual remediation; 9 yeni ssenari (F–O)
- [x] Phase G: tapıntıları hesab (attacker) və severity üzrə filtr + qruplaşdırma; JSON/Markdown hesabat ixracı (`POST /report`); guardrail-lər üçün əvvəl/sonra siyasət fərqi (`policy_diff`); "Qalan tapıntılar" bölməsi

## Qalan iş və cədvəl

| Tarix | İş | Nəticə |
|---|---|---|
| 29 noyabr - 1 dekabr | Bu mərhələni commit et. Qeydiyyat formasını doldur və göndər (son tarix 5 dekabr) | Qeydiyyat tamam |
| 1-3 dekabr | FastAPI: `POST /analyze`, `POST /verify`, nümunə ssenariləri; CORS | Frontend üçün API |
| 3-7 dekabr | Frontend (React + Cytoscape.js): JSON yüklə, qraf, tapıntı kartları, "Düzəlt", əvvəl/sonra, hücum təkrarı animasiyası | **7 dekabr nəzarət nöqtəsi** |
| 7-8 dekabr | Nəzarət nöqtəsi: animasiyalı təkrar + düzəlişdən sonra yoxlama işləmirsə, vaxtı QR-Guard demosuna ver | Qərar |
| 8-10 dekabr | QR-Guard: QR oxuma, link çıxarma, açmadan yoxlama (yönləndirmə zənciri, SSRF qoruması, domen yaşı, brend təqlidi), Azərbaycan dilində izah, test datası | Giriş modulu |
| 10-11 dekabr | İki qatı bir hekayədə birləşdirmək ("giriş necə oğurlanır → sonra nə olur") | Tam demo |
| 11-12 dekabr | Real IAM ixracı ilə yoxlama (sahibinin razılığı ilə), nəticə cədvəli, README, rəsmi DOCX şablonu | Sənədlər |
| 13 dekabr | Dondur. Demo video, slaydlar. Təqdim et | Təqdim |
| 14 dekabr | Ehtiyat gün (son tarix) | |
| 15-16 dekabr | Demo məşqi və final | |

Fərziyyə: həftə içi 2-3 saat, həftə sonu daha çox.

## Münsiflər üçün dürüst cavablar

- "Prowler/PMapper/cloud-audit var": var. Biz giriş mərhələsini (QR fişinq), düzəlişdən sonrakı yenidən yoxlamanı, offline işləməyi və Azərbaycan dilində izahı birləşdiririk. "İlk" demirik.
- "Real hesabda yoxlanıb?": əsas test sintetik ssenarilərdədir. (Real ixrac yoxlanıbsa onu yaz.) Offline dizayn bilərəkdən təhlükəsizlik üçündür.
- "Niyə QR?": QR fişinq 2026-da sürətlə artır, giriş oğurlamağın əsas yollarından biridir; CloudPath giriş oğurlansa belə zərəri məhdudlaşdırır.
- Qaydalar beynəlxalq tədqiqatlara əsaslanır (Bishop Fox, Rhino Security, pathfinding.cloud), amma bu layihədə müstəqil yazılıb. Onların məzmununu kopyalama.

## Qaydalar

- Yalnız sintetik məlumat repoya düşür. Real açar, real hesab ixracı repoya qoyulmur (`.gitignore` buna görə).
- QR-Guard linkləri açmır, JavaScript icra etmir, daxili IP-lərə sorğunu bloklayır.
- Fərqi şişirtmə, rəqəmləri uydurma, nəticələri olduğu kimi yaz.

## Növbəti addım

`backend/api.py` (FastAPI): `/analyze` və `/verify` endpoint-ləri, mövcud `analyze()` və `verify()` funksiyalarını çağırır.

- [x] Phase H: nümunə düymələri A–O tam görünür (D daxil); yükləmə xəbərdarlığı + lokal backend sözləri; offline frontend (Google Fonts → lokal woff2); demo ssenarisi yeniləndi; DOCX/PPTX sinxron; 2 təkrarlı Dress rehearsal (`docs/DEMO_REHEARSAL.md`); offline yoxlama (`docs/OFFLINE_VERIFICATION.md`)
