# CloudPath

QR fişinqdən bulud hesabının ələ keçirilməsinə qədər iki qatlı müdafiə.

**BEU Kiberinnovasiya 2026** müsabiqəsi üçün layihə (fərdi iştirak). Istiqamət: Şəbəkə və Sistem Təhlükəsizliyi.

## Nədir

- **1-ci qat: QR-Guard.** QR koddakı linki səhifəni açmadan yoxlayır (yönləndirmə zənciri, domen yaşı, brend təqlidi) və nəticəni Azərbaycan dilində izah edir.
- **2-ci qat: CloudPath.** AWS hesabının IAM icazələrini yalnız oxuma rejimində, ixrac edilmiş JSON ilə analiz edir. Hücumçunun giriş əldə etdikdən sonra Administrator ola biləcəyi icazə zəncirlərini tapır, hücum hekayəsi və hazır düzəliş təklif edir, düzəlişdən sonra yolun yox olduğunu yoxlayır.

## Təhlükəsizlik prinsipləri

- Sistem **offline** işləyir, AWS açarı tələb etmir və heç nəyi dəyişmir.
- Repoda **yalnız sintetik** məlumat var (`fixtures/`). Real hesab ixracını və ya açarları bura qoymayın.
- Linklər yoxlananda səhifə açılmır, JavaScript icra edilmir, daxili IP-lərə sorğu bloklanır.

## Giriş formatı

1. `aws iam get-account-authorization-details > iam.json`
2. İstəyə görə: `aws lambda list-functions`-un `Functions` siyahısı `LambdaFunctions` açarı ilə eyni fayla əlavə olunur (funksiya və rolun əlaqəsi üçün).

## İşə salmaq

```bash
cd backend
pip install -r requirements.txt
python -m cloudpath.parser ../fixtures/scenario_a_lambda_privesc.json
cd ..
pytest
```

## Status (27 noyabr 2026)

- [x] Repo strukturu
- [x] Sintetik ssenari A (Lambda kodu ilə privilege escalation, 2026 Sysdig hadisəsi əsasında)
- [x] IAM parser və icazə modeli (7 test keçir)
- [ ] Hücum qrafı və qaydalar
- [ ] Düzəliş generatoru və risk balı
- [ ] Frontend (qraf, tapıntı kartları)
- [ ] QR-Guard

Ətraflı plan: [PLAN.md](PLAN.md)
