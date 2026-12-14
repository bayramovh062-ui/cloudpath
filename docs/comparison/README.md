# CloudPath — alət müqayisəsi sübutları (Phase E)

Bu qovluq CloudSplaining 0.9.1-in real icra nəticələrini saxlayır.
Bütün girişlər **syntetik fixture-lərdir** (`fixtures/scenario_*.json`,
`_meta.synthetic: true`) — müstəqil real-world validasiya deyil.

## Fayl strukturu

- `make_inputs.py` — fixture-ləri CloudSplaining-in gözlədiyi
  `aws iam get-account-authorization-details` formatına çevirən skript.
  Yalnız format uyğunlaşdırması edir: `_meta`/`LambdaFunctions` açarları
  silinir, real ixracda həmişə olan sahələr (`PolicyId`, `Path`, `UserId`,
  `RoleId`, `GroupId`, `CreateDate` və s.) sintetik dəyərlərlə doldurulur.
  **Heç bir siyasət məzmunu dəyişilmir.**
- `cloudsplaining-input/` — `make_inputs.py` çıxışı (5 fayl).
- `cloudsplaining-output/<scenario>/iam-findings-*.json` — alətin real
  JSON nəticəsi (saxlanılıb).
- `cloudsplaining-output/<scenario>/iam-results-*.json` — xam nəticə
  (saxlanılıb).

HTML hesabatlar (`iam-report-*.html`, ~6 MB/ssenari) repo-ya daxil edilməyib;
yenidən yaratmaq üçün aşağıdakı əmri işə salın.

## İcra edilmiş əmrlər

```bash
pip install cloudsplaining==0.9.1
python docs/comparison/make_inputs.py
for s in a_lambda_privesc b_iam_permissions c_clean d_assume_chain e_assume_no_permission; do
  cloudsplaining scan \
    -i docs/comparison/cloudsplaining-input/scenario_$s.json \
    -o docs/comparison/cloudsplaining-output/$s -s
done
```

Versiya: **cloudsplaining 0.9.1** (`cloudsplaining --version` ilə təsdiqlənib).
İstifadə olunan flag-lər: yalnız `-i` (input), `-o` (output), `-s`
(raportu brauzerdə açma). Default exclusions və severity filtri olduğu
kimi buraxılıb — nəticələr alətin standart konfiqurasiyasını əks etdirir.

## Vacib konfiqurasiya qeydi

CloudSplaining-in **default exclusions** siyahısına `AdministratorAccess`
daxildir — ona görə fixture-lərdəki `AdministratorAccess` attachment-ları
hesabatda görünmür. Bu, alətin standart davranışıdır, biz tərəfindən
dəyişilməyib.

## PMapper

**İcra edilməyib.** PMapper (`graph create`) AWS API-lərinə canlı
sorğu göndərən alətdir; lokal `--account` rejimi yalnız əvvəlcədən
yaradılmış graph məlumatı üzərində işləyir. Eyni JSON ixracını oxuyan
offline rejimi yoxdur. AWS hesabı icazəsi olmadığı üçün PMapper
müqayisəsi "Not executed" kimi qeyd olunur (bax: `docs/RESULTS.md`).

## Real IAM ixracı

Test mühitində AWS girişi (credentials/CLI) mövcud deyil, ona görə
IAMVulnerable/CloudGoat ssenarisindən real `get-account-authorization-details`
ixracı götürülməyib. Bu, sahibin icazəsi və təcrid olunmuş test hesabı
tələb edir; detallar `docs/RESULTS.md` → "Qalan işlər"-də.
