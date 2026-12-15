# CloudPath — Demo video storyboard

**Status:** Video hələ yazılmayıb — manual recording tələb olunur.
Bu mühitdə etibarlı ekran yazma/video render aləti yoxdur; aşağıdakı storyboard
manual yazı üçün tam hazırlıq sənədidir. Hədəf uzunluq: ~3 dəqiqə (180 saniyə).

Əvvəlcədən: `uvicorn api:app --port 8000` və `npm run dev` işlək; brauzerdə
http://localhost:5173 açıq; ekran yazma proqramı (OBS, Xbox Game Bar və s.)
hazır; mikrofon yoxdursa — `docs/DEMO_SCRIPT.md`-dəki repliklər altyazı kimi
daxil edilir.

Qeyd: demo tam offline işləyir; `live` rejimi aktivdirsə domen yaşı dəqiqləşər.

---

| # | Vaxt | Səhnə / ekran | Ekranda görülməli | Gözlənilən nəticə | Azərbaycan dilində şərh |
|---|------|---------------|-------------------|---------------------|--------------------------|
| 1 | 0:00–0:15 | Ana səhifə `localhost:5173` | Başlıq, fayl yükləmə sahəsi, A/B/C kartları | Loading bitib, düymələr aktiv | «Bu gün CloudPath-i təqdim edirəm — iki qatlı müdafiə sistemi.» |
| 2 | 0:15–0:30 | Eyni səhifə, kartlara yaxınlaşma | Ssenari təsvirləri | Kartlar oxunaqlı | «Problem: hücumçu phishing ilə giriş oğurlayır, sonra bulud hesabında irəliləyir.» |
| 3 | 0:30–0:45 | «A» kartı → «Aç» | Keçid `/analiz`-ə | Analiz avtomatik işləyir | «İxrac edilmiş IAM konfiqurasiyasını yükləyirik — sistem tam offline.» |
| 4 | 0:45–1:10 | `/analiz` yuxarı panel | Stat kartları: Risk 10, 1 tapıntı; risk_score_note mətni | Bal + izah görünür | «Kritik tapıntı: dev-ali admin deyil, amma admin-roletli Lambda-nın kodunu dəyişə bilir. Balın altında vacib qeyd var.» |
| 5 | 1:10–1:35 | `/analiz` qraf bölməsi | Qırmızı hücum zənciri, leqenda | İstifadəçi→Lambda→rol→Administrator | «Qraf kim nəyə çata bildiyini göstərir; qırmızı zəncir aktiv yol.» |
| 6 | 1:35–1:55 | Sağ panel tapıntı kartı | Hekayə, «Düzəliş:», Guardrail Detayları | Azərbaycan dili izah + Deny JSON | «Hər tapıntının sadə izahı və hazır qoruyucu siyasəti var.» |
| 7 | 1:55–2:25 | `/replay/f1` | Animasiya addımları, progressbar, sürət nəzarəti | 3 addım: kod → rol icrası → admin | «İndi ən vacib hissə: hücum yolu addım-addım animasiya ilə göstərilir.» |
| 8 | 2:25–2:55 | «Düzəlt və yenidən yoxla» → `/duzelis` | 10 → 0 bal müqayisəsi, guardrail JSON | «1 hücum yolu bağlandı» | «Düzəliş tətbiq olunur və eyni analiz yenidən işlədilir — yol bağlandığı sübut olunur.» |
| 9 | 2:55–3:10 | `/qr-guard`, «Link yapışdır» | Şübhəli link + «Yoxla» | Risk balı, «Açma!» qərarı, izah | «Birinci qat: QR linki səhifəni açmadan yoxlanılır.» |
| 10 | 3:10–3:25 | `/netice` | Ssenari cədvəli + QR nəticələri | A=10→0, B=20→0, C=təmiz | «Yekun: yol tapılır, izah edilir, düzəldilir və sübut edilir. Təşəkkürlər!» |

**Transition təklifləri:** Səhifə keçidlərində 0.5s fade; hər səhnə üçün altyazı
sözü ekranın alt hissəsində; ssenari 9 (B/C ssenariləri) vaxt qalsa əlavə olunur.

**Screenshot siyahısı (video üçün lazımdır):**
- `01-landing.png` — ana səhifə
- `02-dashboard.png` — /analiz risk paneli + qraf
- `03-finding.png` — tapıntı kartı açıq vəziyyətdə
- `04-replay.png` — /replay animasiyanın ortası
- `05-fixed.png` — /duzelis əvvəl/sonra
- `06-qrguard.png` — QR-Guard nəticə ekranı
- `07-results.png` — /netice cədvəli
