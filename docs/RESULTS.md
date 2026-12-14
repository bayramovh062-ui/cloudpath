# CloudPath — Qiymətləndirmə nəticələri

Mənbə: `GET /results` endpoint-i — bütün rəqəmlər hər sorğuda canlı
`verify_raw()` analizi ilə hesablanır, heç biri əllə yazılmayıb. Altlıq:
`fixtures/scenario_*.json` (hamısı sintetikdir, `_meta.synthetic: true`).
Əlavə kimi `fixtures/qr_links.json` üzərində QR-Guard offline analizi ölçülüb.

Testlər: `pytest` — **79/79 keçir** (bu sənəd yazıldığı anda).
Qayda sayı: **11** (`RULE_COUNT`: 2 Lambda qaydası + `PASSROLE-LAMBDA` +
`ASSUME-ROLE-CHAIN` + 7 IAM icazə qaydası).

## IAM ssenari cədvəli

| Ssenari | Tapılan yol (findings) | Risk əvvəl | Risk sonra | Yol bağlandı? | Yalançı müsbət | Buraxılmış |
|---|---|---|---|---|---|---|
| A — Lambda privesc | 1: `LAMBDA-CODE-UPDATE` (dev-ali → report-generator → lambda-admin-role) | 10 | 0 | Bəli | 0 | 0 |
| B — IAM icazələri | 3: `PASSROLE-LAMBDA` (dev-kamran), `IAM-PUT-USER-POLICY` (dev-nigar), `IAM-CREATE-ACCESS-KEY` (ops-farid) | 25 | 0 | Bəli | 0 | 0 |
| C — Təmiz hesab | 0 | 0 | 0 | Təmiz | 0 | 0 |
| D — AssumeRole zənciri | 2: `LAMBDA-CODE-UPDATE` (deploy-role), `ASSUME-ROLE-CHAIN` (deploy-user → deploy-role → report-generator → lambda-admin-role) | 20 | 0 | Bəli | 0 | 0 |
| E — Trust var, icazə yox | 1: `LAMBDA-CODE-UPDATE` (deploy-role); zəncir YOX | 10 | 0 | Bəli | 0 | 0 |

Risk balı çəkisi: kritik = 10, yüksək = 5, orta = 2.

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
tətbiq olunur və **eyni analiz yenidən işlədilir**. 0 bal = alətin 11 qaydasına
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

## Məhdudiyyətlər (qısa)

- Test datası sintetikdir; real AWS ixracı ilə yoxlama hələ aparılmayıb.
- Permission boundary, SCP, resurs əsaslı siyasətlər, Condition və cross-account
  modellər dəqiq qiymətləndirilmir (ətraflı: README → Məhdudiyyətlər).
- Yuxarıdakı rəqəmlər yalnız bu üç ssenari və 40 linklik QR test seti üçündür;
  universal "heç bir yol tapılmır" iddiası deyil.
