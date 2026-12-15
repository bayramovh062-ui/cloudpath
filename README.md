# CloudPath

QR fişinqdən bulud hesabının ələ keçirilməsinə qədər iki qatlı müdafiə.

**BEU Kiberinnovasiya 2026** müsabiqəsi üçün layihə (fərdi iştirak). İstiqamət: Şəbəkə və Sistem Təhlükəsizliyi.

Layihənin ətraflı izahı (başqa AI və ya yeni iştirakçı üçün): [AI_BRIEF.md](AI_BRIEF.md). Plan: [PLAN.md](PLAN.md). Demo ssenarisi: [docs/DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md). Ölçmə nəticələri: [docs/RESULTS.md](docs/RESULTS.md). Layihə sənədi: `docs/CloudPath_Project_Document.docx`, prezentasiya: `docs/CloudPath_Presentation.pptx`.

## Nədir

- **1-ci qat: QR-Guard.** QR koddakı linki səhifəni açmadan yoxlayır (yönləndirmə zənciri, domen yaşı, brend təqlidi) və nəticəni Azərbaycan dilində izah edir. *(qurulub: `POST /qr/check`, `POST /qr/decode`)*
- **2-ci qat: CloudPath.** AWS hesabının IAM icazələrini yalnız oxuma rejimində, ixrac edilmiş JSON ilə analiz edir. Hücumçunun giriş əldə etdikdən sonra Administrator ola biləcəyi icazə zəncirlərini tapır, hücum hekayəsi və hazır düzəliş (Deny siyasəti) yaradır, düzəliş tətbiq edildikdən sonra analizi yenidən işlədib yolun yox olduğunu və risk balının azaldığını göstərir.

## Təhlükəsizlik prinsipləri

- Sistem **offline** işləyir, AWS açarı tələb etmir və heç nəyi dəyişmir (düzəliş yalnız yaddaşdakı kopiyada tətbiq olunur).
- Repoda **yalnız sintetik** məlumat var (`fixtures/`). Real hesab ixracını və ya açarları bura qoymayın.
- Linklər yoxlananda səhifə açılmır, JavaScript icra edilmir, daxili IP-lərə sorğu bloklanır.
- QR-Guard test dəsti (**40 sintetik link**) analizin qaydalarını yazan şəxslə eyni şəxs tərəfindən hazırlanıb — bu, müstəqil benchmark **deyil** və ümumi aşkarlama dəqiqliyinin sübutu sayılmamalıdır; nəticələr yalnız layihənin öz ssenarilərində davranışı göstərir. Müstəqil validasiya gələcək işdir.

## Məhdudiyyətlər

CloudPath tam AWS IAM avtorizasiya simulatoru **deyil** və hər mümkün imtiyaz yüksəlişi yolunu tapdığını **iddia etmir**. Aşağıdakılar dəqiq qiymətləndirilmir:

- **Permission boundary-lər** dəqiq qiymətləndirilmir (sərhəd Crossing davranışı tam modellaşdırılmır).
- **AWS Organizations SCP** siyasətləri dəqiq qiymətləndirilmir (SCP-lər ixrac formatında yoxdur).
- **Resurs əsaslı siyasətlər** (S3 bucket policy, KMS key policy, Lambda resource policy və s.) dəqiq qiymətləndirilmir — yalnız identity-based siyasətlər oxunur.
- **IAM Condition** qiymətləndirməsi dəqiq deyil: `Condition` olan Allow **xərçəng kimi sayılır** (müdafiəçi üçün ən pis hal), Condition olan Deny isə nəzərə alınmır.
- **Cross-account** icazə modelləri modellaşdırılmır: yalnız eyni hesab daxilindəki principal-lar arasındakı keçidlər analiz olunur.
- Risk balı 0 = yalnız alətin öz 16 qaydasına görə yol tapılmadı; hesabın təhlükəsiz olduğu demək deyil.

## Analiz necə işləyir

1. **Parser** (`cloudpath/parser.py`): `aws iam get-account-authorization-details` çıxışını oxuyur — istifadəçilər, rollar, inline və managed siyasətlər, Lambda funksiyası–icra rolu əlaqəsi. Hər principal üçün `can(action, resource)` sorğusu cavablandırılır; `NotAction`, `NotResource`, `iam:*` və `arn:aws:iam::*:user/*` kimi nümunələr AWS semantikasına uyğun şərh olunur.
2. **Hücum qrafı** (`cloudpath/graph.py`): principal → Lambda funksiyası (`can_update_code`) → icra rolu (`runs_as`) istiqamətində şəbəkə qurulur.
3. **Qaydalar** (`cloudpath/rules/`): 16 qayda — 2 Lambda qaydası (`LAMBDA-CODE-UPDATE`, `LAMBDA-CONFIG-UPDATE`), `PASSROLE-LAMBDA`, `PASSROLE-EC2` (PassRole+RunInstances, yalnız EC2-yə etibar edən rollar), `CLOUDTRAIL-EVASION` (StopLogging/DeleteTrail — monitorinq pozuntusu, admin yüksəlməsi deyil), `LAMBDA-ENV-SECRETS`, `S3-PUBLIC-BUCKET`, `EC2-IMDSV1` (son üçü **manual remediation**: avtomatik Deny ilə bağlanmır), `ASSUME-ROLE-CHAIN` (çoxaddımlı rol götürmə zəncirləri) və 7 data-driven IAM icazə qaydası.
4. **Tapıntılar**: hər biri Azərbaycan dilində hekayə, tövsiyə, sübut (`evidence`) və maşın üçün düzəliş təsviri (`fix`) daşıyır.
5. **Risk balı** (`cloudpath/scoring.py`): 0–25 aralığında, həmişə tamreqimlidir. Xam bal = kritik×10 + yüksək×5 + orta×2; 15-ə qədər xallar tam sayılır, 15-dən yuxarısı yarı qiymətlə, 35 xalda 25-ə doyur. Bal yalnız tapılan yolları sayır; `summary.raw_score` xam dəyəri audit üçün saxlayır.
6. **Düzəliş və yoxlama** (`cloudpath/fixes.py`): hər tapıntı üçün `cloudpath-guardrail` adlı açıq Deny inline siyasəti yaradılır, yaddaşdakı nüsxəyə tətbiq olunur və **eyni analiz yenidən işlədilir** — yolun bağlandığı və balın düşdüyü sübut olunur.

## Quraşdırma və işə salmaq

```bash
cd backend
pip install -r requirements.txt
python -m cloudpath.analyze ../fixtures/scenario_b_iam_permissions.json --verify
cd ..
pytest
```

API və frontend (iki ayrı terminal):

```bash
cd backend && uvicorn api:app --reload --port 8000
cd frontend && npm install && npm run dev   # http://localhost:5173
```

## Production-a yerləşdirmə: `ALLOW_LIVE`

`POST /qr/check` və `POST /qr/decode` `live=true` ilə yönləndirmə zəncirini izləyə və domen yaşını yoxlaya bilər — yəni server istifadəçinin verdiyi URL-lərə şəbəkə sorğusu göndərir. **Canlı rejim susmaya görə SÖNDÜRÜLMÜŞDÜR**: yalnız `ALLOW_LIVE=1` açıq şəkildə veriləndə aktivləşir; dəyişənin olmaması və ya yanlış dəyər təhlükəsiz şəkildə söndürülmüş sayılır. Canlı rejimdə belə DNS-rebinding qoruması var (hostname bir dəfə resolve olunur, sorğu yalnız təsdiqlənmiş IP-yə, orijinal Host/SNI ilə gedir, hər redirect yenidən yoxlanılır), lakin ictimai deployment-də canlı rejimi ümumiyyətlə açmamaq ən təhlükəsiz seçimdir:

```bash
# live rejim (yalnız lazım olduqda, nəzarətli mühitdə):
ALLOW_LIVE=1 uvicorn api:app --port 8000
# susmaya görə: live bağlıdır, heç nə etmək lazım deyil
```

## Giriş formatı

1. `aws iam get-account-authorization-details > iam.json`
2. İstəyə görə: `aws lambda list-functions`-un `Functions` siyahısı `LambdaFunctions` açarı ilə eyni fayla əlavə olunur (funksiya və rolun əlaqəsi üçün).

## Status (14 dekabr 2026)

- [x] Repo strukturu, IAM parser, hücum qrafı
- [x] 16 qayda: Lambda (2), `PASSROLE-LAMBDA`, `PASSROLE-EC2`, `CLOUDTRAIL-EVASION`, `LAMBDA-ENV-SECRETS`, `S3-PUBLIC-BUCKET`, `EC2-IMDSV1`, `ASSUME-ROLE-CHAIN`, 7 IAM icazə qaydası
- [x] Düzəliş generatoru, düzəlişdən sonra yenidən yoxlama, risk balı
- [x] Sintetik ssenarilər A–Q (198 test keçir)
- [x] FastAPI (`/analyze`, `/verify`, `/samples`, `/results`, `/report` (JSON/MD ixrac), `/qr/check`, `/qr/decode`), testlər `tests/test_api.py`
- [x] Frontend (Stitch dizaynı əsasında): yükləmə, analiz paneli, hücum təkrarı, düzəliş nəticəsi, nəticələr cədvəli, QR-Guard səhifəsi — brauzerdə yoxlanıb
- [x] Tapıntı UX-i: hesab (attacker) + severity filtrləri, qruplaşdırma, JSON/Markdown hesabat ixracı (filtrlər hesabatda göstərilir), guardrail-lər üçün əvvəl/sonra siyasət fərqi, "Qalan tapıntılar" bölməsi
- [x] Offline frontend: Inter/Source Code Pro/Material Symbols lokal `frontend/public/fonts/`-da (CDN yoxdur); yükləmə sahəsində real açar xəbərdarlığı
- [x] QR-Guard: link analizi, QR şəkli oxuma (opencv), 40 linklik sintetik test seti (20/20 benign, 20/20 suspicious), testlər `tests/test_qrguard.py`
- [x] QR-Guard təhlükəsizlik sərtləşdirməsi: DNS bir dəfə resolve olunur, sorğu yalnız təsdiqlənmiş IP-yə gedir (rebinding qoruması), Host/SNI orijinal hostu saxlayır, hər redirect yenidən yoxlanılır, `ALLOW_LIVE` susmaya görə sönülüdür
- [x] Sənədlər: demo ssenarisi, nəticələr cədvəli, layihə sənədi (DOCX), prezentasiya (PPTX)
- [x] CloudSplaining 0.9.1 ilə real müqayisə (eyni sintetik ssenarilər üzərində, sübutlar `docs/comparison/`, təhlil `docs/RESULTS.md`); gözlənilən nəticələr fixture `_meta.expected_findings`-dədir
- [ ] Real IAM ixracı ilə yoxlama (sahibin icazəsi + təcrid olunmuş test hesabı lazımdır), PMapper (canlı AWS hesabı tələb edir — icra olunmayıb), demo video (ssenari hazır: `docs/VIDEO_STORYBOARD.md`)
