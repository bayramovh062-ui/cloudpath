# CloudPath — Qiymətləndirmə nəticələri

Mənbə: `GET /results` endpoint-i — bütün rəqəmlər hər sorğuda canlı
`verify_raw()` analizi ilə hesablanır, heç biri əllə yazılmayıb. Altlıq:
`fixtures/scenario_*.json` (hamısı sintetikdir, `_meta.synthetic: true`).
Əlavə kimi `fixtures/qr_links.json` üzərində QR-Guard offline analizi ölçülüb.

Testlər: `pytest` — **198/198 keçir** (bu sənəd yazıldığı anda).
Qayda sayı: **16** (`RULE_COUNT`: 2 Lambda qaydası + `PASSROLE-LAMBDA` +
`PASSROLE-EC2` + `CLOUDTRAIL-EVASION` + `LAMBDA-ENV-SECRETS` +
`S3-PUBLIC-BUCKET` + `EC2-IMDSV1` + `ASSUME-ROLE-CHAIN` + 7 IAM icazə qaydası).
Gözlənilən nəticələr fixture-lərin `_meta.expected_findings` sahəsində saxlanılır
(Phase E: `api.py`-dəki mərkəzi cədvəl silinib).

## IAM ssenari cədvəli

| Ssenari | Tapılan yol (findings) | Risk əvvəl | Risk sonra | Yol bağlandı? | Yalançı müsbət | Buraxılmış |
|---|---|---|---|---|---|---|
| A — Lambda privesc | 1: `LAMBDA-CODE-UPDATE` (dev-ali → report-generator → lambda-admin-role) | 10 | 0 | Bəli | 0 | 0 |
| B — IAM icazələri | 3: `PASSROLE-LAMBDA` (dev-kamran), `IAM-PUT-USER-POLICY` (dev-nigar), `IAM-CREATE-ACCESS-KEY` (ops-farid) | 20 | 0 | Bəli | 0 | 0 |
| C — Təmiz hesab | 0 | 0 | 0 | Təmiz | 0 | 0 |
| D — AssumeRole zənciri | 2: `LAMBDA-CODE-UPDATE` (deploy-role), `ASSUME-ROLE-CHAIN` (deploy-user → deploy-role → report-generator → lambda-admin-role) | 18 | 0 | Bəli | 0 | 0 |
| E — Trust var, icazə yox | 1: `LAMBDA-CODE-UPDATE` (deploy-role); zəncir YOX | 10 | 0 | Bəli | 0 | 0 |
| F — PassRole+EC2 | 1: `PASSROLE-EC2` (deploy-ci → ec2-admin-role, EC2 trust) | 10 | 0 | Bəli | 0 | 0 |
| G — PassRole, EC2 trust yox | 0 (rol yalnız lambda-ya etibar edir) | 0 | 0 | Təmiz | 0 | 0 |
| H — CloudTrail | 2: `CLOUDTRAIL-EVASION` (watch-user StopLogging, audit-user DeleteTrail) — monitorinq pozuntusu, admin deyil | 10 | 0 | Bəli | 0 | 0 |
| I — CloudTrailDenied | 0 (açıq Deny icazəni üstələyir) | 0 | 0 | Təmiz | 0 | 0 |
| J — Lambda env secrets | 1: `LAMBDA-ENV-SECRETS` (payment-processor; yalnız DƏYİŞƏN ADLARI) | 5 | 5 | Manual — bağlanmır | 0 | 0 |
| K — Lambda env təmiz | 0 (adi dəyişən adları) | 0 | 0 | Təmiz | 0 | 0 |
| L — S3 public | 2: `S3-PUBLIC-BUCKET` (public-assets PAB sönülü, open-logs ictimai politika) | 10 | 10 | Manual — bağlanmır | 0 | 0 |
| N — IMDSv1 | 1: `EC2-IMDSV1` (i-0aaa111, HttpTokens=optional) | 5 | 5 | Manual — bağlanmır | 0 | 0 |
| O — IMDSv2/missing | 0 (required + MetadataOptions yoxdur) | 0 | 0 | Təmiz | 0 | 0 |
| P — PassRole+EC2 scoped | 1: `PASSROLE-EC2` (resurs-scoped RunInstances grantləri) | 10 | 0 | Bəli | 0 | 0 |
| Q — PassRole+EC2 partial | 0 (launch üçün lazım olan resurs tipləri natamam) | 0 | 0 | Təmiz | 0 | 0 |

Risk balı 0–25 aralığındadır və həmişə tamreqimlidir. Xam çəkilər: kritik =
10, yüksək = 5, orta = 2; 15-ə qədər xallar tam sayılır, 15-dən yuxarısı yarı
qiymətlədir, 35 xalda 25-ə doyur (məsələn, xam 25 → 20, xam 30 → 23).
Göstərilən bal monoton qeyri-azalandır; yuvarlaqlaşdırma və ya doyma üzündən
fərqli xam ballar bərabər bal verə bilər. Xam bal `summary.raw_score`-da
saxlanılır.

Qeyd (Phase F): J, L və N ssenarilərində `verify()` qəsdən balı sıfırlamır —
bu tapıntılar **manual remediation**-dir (Lambda env dəyişikliyi, bucket
konfiqurasiyası, instans metadata-sı lazımdır); ümumi IAM Deny ilə həll
olunmur, ona görə guardrail yaradılmır və tapıntı yenidən analizdə yalnız
konfiqurasiya həqiqətən dəyişəndə yox olur. `CLOUDTRAIL-EVASION`
`reaches_admin=False` daşıyır — admin yüksəlməsi kimi sayılmır və
AssumeRole zəncirlərinə qatılmır.

### A ssenarisinin gözlənilən nəticəsi (fixture `_meta.expected_path` ilə uyğun)

`dev-ali -> lambda:UpdateFunctionCode on report-generator -> role lambda-admin-role (AdministratorAccess)`

### B ssenarisinin gözlənilən nəticələri (fixture `_meta` ilə uyğun)

- `dev-nigar: IAM-PUT-USER-POLICY`
- `dev-kamran: PASSROLE-LAMBDA`
- `ops-farid: IAM-CREATE-ACCESS-KEY`
- Təmiz qalmalı idi: `scoped-sevinc` (resursla məhdudlaşdırılıb), `admin-root` (artıq admin)

Hər iki halda gözlənilən və real nəticə üst-üstə düşür; `/results`-in
`false_positives` və `missed` sütunları 0-dır.

### "Risk sonra = 0" nə deməkdir?

Düzəliş (`cloudpath-guardrail` açıq Deny inline siyasətləri) yaddaşdakı nüsxəyə
tətbiq olunur və **eyni analiz yenidən işlədilir**. 0 bal = alətin 16 qaydasına
görə yol qalmayıb; hesabın ümumiyyətlə təhlükəsiz olduğu demək deyil
(bax: README → Məhdudiyyətlər).

## QR-Guard nəticələri

`fixtures/qr_links.json` (40 sintetik link: 20 benign + 20 suspicious) üzərində
offline analiz (`evaluate`):

| Göstərici | Dəyər |
|---|---|
| Benign linklər | 20 / 20 düzgün "təhlükəsiz" |
| Şübhəli linklər tutulan | 20 / 20 |
| Yalançı müsbət | 0 |
| Buraxılmış | 0 |

Qeyd (fixture-in öz `_meta`-sindən): test seti müəllif tərəfindən yazılıb və
analiz qaydaları ilə eyni şəxs tərəfindən hazırlanıb, ona görə nəticə real
dünyadan optimist ola bilər. Şübhəli linklər uydurmadır, heç vaxt açılmır.
`domain_age_days` yalnız domen yaşı məlum olan hallar üçündür.

## CloudSplaining müqayisəsi (real icra)

CloudSplaining **0.9.1** eyni IAM JSON-ları üzərində real işə salınıb
(sanitize olunmuş kopyalar: `docs/comparison/cloudsplaining-input/`,
nəticələr: `docs/comparison/cloudsplaining-output/`, ətraflı:
`docs/comparison/README.md`). Girişlər sintetik fixture-lərdir — bu,
müstəqil real-world validasiya deyil.

CloudSplaining "privilege escalation" kateqoriyasında konkret tapıntı
(`findings`) verdikləri:

| Ssenari | CloudPath findings | CloudSplaining PE findings | Qeydlər |
|---|---|---|---|
| A — Lambda privesc | 1 | **0** | CloudSplaining `lambda:UpdateFunctionCode`-u konkret privesc kombinasiyası saymır; Lambda funksiya→icra rolu əlaqəsi `get-account-authorization-details` formatında ümumiyyətlə yoxdur, ona görə yol qurula bilmir. `lambda-developer-access` PE kateqoriyasında görünür, amma `findings` boşdur. |
| B — IAM icazələri | 3 | **3** (eyni 3 principal) | `iam-self-service`→PutUserPolicy, `lambda-deployer`→PassExistingRoleToNewLambdaThenInvoke, `key-rotation-helper`→CreateAccessKey. CloudPath-in 3 tapıntısı ilə üst-üstə düşür. |
| C — Təmiz | 0 | **0** | Uyğun. |
| D — AssumeRole zənciri | 2 | **0** | `sts:AssumeRole` və Lambda→rol zənciri CloudSplaining-in kombinasiyalarında yoxdur; `AdministratorAccess` default exclusions-a daxildir. |
| E — Trust var, icazə yox | 1 | **0** | Uyğun (CloudPath-in tək tapıntısı deploy-role-un öz şişirtmə hüququdur). |

Əlavə qeydlər:

- CloudSplaining başqa risk kateqoriyalarını da ölçür (məs.,
  `ReadOnlyAccess` üzərində `s3:GetObject` → DataExfiltration,
  `logs:*` → InfrastructureModification). Bu, hücum yolu deyil, aksiya
  səviyyəli risk siyahısıdır — birbaşa müqayisə obyektləri fərqlidir.
- CloudSplaining default exclusions `AdministratorAccess`-i əhatə edir;
  biz bu davranışı dəyişmədik.
- **PMapper: Not executed.** `graph create` canlı AWS API sorğuları tələb
  edir; eyni JSON ixracını oxuyan offline rejimi yoxdur və icazəli test
  AWS hesabı mövcud deyil.
- **Real IAM ixracı: aparılmayıb.** Mühitdə AWS credentials/CLI yoxdur.
  Lazım olan: sahibin icazəsi ilə təcrid olunmuş test hesabı, üzərində
  IAMVulnerable və ya CloudGoat ssenarisinin qurulması, sonra
  `aws iam get-account-authorization-details` ixracının (sızma riski
  olmadan, repo-ya commit edilmədən) bu pipeline-a verilməsi.

## Məhdudiyyətlər (qısa)

- Test datası sintetikdir; real AWS ixracı ilə yoxlama hələ aparılmayıb.
- Müqayisə yalnız CloudSplaining ilədir; PMapper icra olunmayıb.
- Permission boundary, SCP, resurs əsaslı siyasətlər, Condition və cross-account
  modellər dəqiq qiymətləndirilmir (ətraflı: README → Məhdudiyyətlər).
- Yuxarıdakı rəqəmlər yalnız bu üç ssenari və 40 linklik QR test seti üçündür;
  universal "heç bir yol tapılmır" iddiası deyil.
