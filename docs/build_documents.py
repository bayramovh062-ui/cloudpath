"""Generate docs/CloudPath_Project_Document.docx and docs/CloudPath_Presentation.pptx.

Requires: python-docx, python-pptx, pillow  (pip install python-docx python-pptx)

Run from the repo root:  python docs/build_documents.py
All content describes the actual implementation; numbers come from the real
rule/test counts (16 rules, 198 tests) and the /results fixtures.
"""
from pathlib import Path

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor
from pptx import Presentation
from pptx.dml.color import RGBColor as PptxRGB
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.util import Emu, Inches, Pt as PPt

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
ASSETS = DOCS / "assets"
ASSETS.mkdir(exist_ok=True)

# Palette (matches the frontend dark theme accents)
NAVY = RGBColor(0x0F, 0x17, 0x2A)
BLUE = RGBColor(0x3B, 0x82, 0xF6)
RED = RGBColor(0xDC, 0x26, 0x26)
GREEN = RGBColor(0x16, 0xA3, 0x4A)
AMBER = RGBColor(0xEA, 0xB3, 0x08)
GREY = RGBColor(0x64, 0x74, 0x8B)
LIGHT = RGBColor(0xF1, 0xF5, 0xF9)

P_NAVY = PptxRGB(0x0F, 0x17, 0x2A)
P_BLUE = PptxRGB(0x3B, 0x82, 0xF6)
P_RED = PptxRGB(0xDC, 0x26, 0x26)
P_GREEN = PptxRGB(0x16, 0xA3, 0x4A)
P_AMBER = PptxRGB(0xEA, 0xB3, 0x08)
P_GREY = PptxRGB(0x64, 0x74, 0x8B)
P_LIGHT = PptxRGB(0xF1, 0xF5, 0xF9)
P_WHITE = PptxRGB(0xFF, 0xFF, 0xFF)

RULES = [
    ("LAMBDA-CODE-UPDATE", "Lambda kodunu dəyişərək admin hüququ", "critical"),
    ("LAMBDA-CONFIG-UPDATE", "Lambda konfiqurasiyasını (layer/handler/env) dəyişərək admin hüququ", "critical"),
    ("PASSROLE-LAMBDA", "iam:PassRole + Lambda ilə admin rolu icrası", "critical"),
    ("ASSUME-ROLE-CHAIN", "sts:AssumeRole zənciri ilə admin hüququ", "critical"),
    ("PASSROLE-EC2", "iam:PassRole + ec2:RunInstances (EC2 trust)", "critical"),
    ("CLOUDTRAIL-EVASION", "cloudtrail:StopLogging/DeleteTrail", "high"),
    ("LAMBDA-ENV-SECRETS", "Lambda env-də potensial sirrlər (manual)", "high"),
    ("S3-PUBLIC-BUCKET", "İctimai S3 bucket (manual)", "high"),
    ("EC2-IMDSV1", "IMDSv1 aktiv instans (manual)", "high"),
    ("IAM-PUT-USER-POLICY", "iam:PutUserPolicy ilə özünə admin siyasəti", "critical"),
    ("IAM-ATTACH-USER-POLICY", "iam:AttachUserPolicy ilə AdministratorAccess qoşmaq", "critical"),
    ("IAM-ATTACH-ROLE-POLICY", "iam:AttachRolePolicy + sts:AssumeRole", "critical"),
    ("IAM-CREATE-POLICY-VERSION", "iam:CreatePolicyVersion ilə siyasəti admin etmək", "critical"),
    ("IAM-CREATE-ACCESS-KEY", "iam:CreateAccessKey ilə admin adından daxil olmaq", "high"),
    ("IAM-UPDATE-LOGIN-PROFILE", "iam:UpdateLoginProfile ilə parol dəyişmək", "high"),
    ("IAM-UPDATE-ASSUME-ROLE-POLICY", "iam:UpdateAssumeRolePolicy + sts:AssumeRole", "critical"),
]

# ---------------------------------------------------------------------------
# Architecture diagram (PIL)
# ---------------------------------------------------------------------------

def build_architecture_png():
    from PIL import Image, ImageDraw, ImageFont

    W, H = 1600, 760
    img = Image.new("RGB", (W, H), "#0F172A")
    d = ImageDraw.Draw(img)
    try:
        font = ImageFont.truetype("arial.ttf", 26)
        font_b = ImageFont.truetype("arialbd.ttf", 30)
        font_s = ImageFont.truetype("arial.ttf", 22)
    except OSError:
        font = font_b = font_s = ImageFont.load_default()

    def box(x, y, w, h, title, sub, fill, outline=None):
        d.rounded_rectangle([x, y, x + w, y + h], radius=14, fill=fill,
                            outline=outline or "#334155", width=2)
        d.text((x + w / 2, y + h / 2 - 22), title, font=font_b, fill="#F8FAFC",
               anchor="mm")
        d.text((x + w / 2, y + h / 2 + 18), sub, font=font_s, fill="#CBD5E1",
               anchor="mm")

    def arrow(x1, y1, x2, y2, label=""):
        d.line([x1, y1, x2, y2], fill="#FBBF24", width=4)
        # arrow head
        d.polygon([(x2, y2), (x2 - 14, y2 - 8), (x2 - 14, y2 + 8)], fill="#FBBF24")
        if label:
            d.text(((x1 + x2) / 2, (y1 + y2) / 2 - 18), label, font=font_s,
                   fill="#FDE68A", anchor="mm")

    d.text((W / 2, 36), "CloudPath — sistem arxitekturası", font=font_b,
           fill="#F8FAFC", anchor="mm")

    # Layer 1: inputs
    box(60, 110, 330, 90, "İstifadəçi", "IAM JSON ixracı / QR şəkli", "#1E3A8A")
    box(60, 300, 330, 90, "Frontend", "React + Vite + Cytoscape.js", "#1E3A8A")
    box(60, 490, 330, 90, "QR-Guard", "link yoxlaması (offline)", "#1E3A8A")

    # Layer 2: API
    box(560, 110, 480, 90, "FastAPI backend", "POST /analyze /verify /qr/*", "#0E7490")

    # Layer 3: engine
    box(560, 300, 480, 200, "Analiz mühərriki (cloudpath/)",
        "parser → graph → rules → scoring → fixes", "#7C2D12")

    # Layer 4: outputs
    box(1180, 110, 360, 90, "Tapıntılar + hekayə", "azərbaycan dilində", "#14532D")
    box(1180, 300, 360, 90, "Hücum qrafı + replay", "addım-addım animasiya", "#14532D")
    box(1180, 490, 360, 90, "Düzəliş + verify", "Deny siyasəti, yenidən analiz", "#14532D")

    # arrows
    arrow(390, 155, 560, 155, "HTTPS/JSON")
    arrow(390, 345, 560, 345)
    arrow(390, 535, 560, 535)
    arrow(1040, 155, 1180, 155)
    arrow(800, 200, 800, 300)
    arrow(1040, 380, 1180, 345, "viewmodel")
    arrow(1040, 470, 1180, 535)

    img.save(ASSETS / "architecture.png")
    return ASSETS / "architecture.png"


# ---------------------------------------------------------------------------
# DOCX helpers
# ---------------------------------------------------------------------------

def add_page_field(paragraph):
    run = paragraph.add_run()
    fld_begin = OxmlElement("w:fldChar"); fld_begin.set(qn("w:fldCharType"), "begin")
    instr = OxmlElement("w:instrText"); instr.set(qn("xml:space"), "preserve"); instr.text = "PAGE"
    fld_end = OxmlElement("w:fldChar"); fld_end.set(qn("w:fldCharType"), "end")
    run._r.append(fld_begin); run._r.append(instr); run._r.append(fld_end)


def style_doc(doc):
    st = doc.styles["Normal"]
    st.font.name = "Calibri"
    st.font.size = Pt(11)
    for name, size, color in (("Heading 1", 20, NAVY), ("Heading 2", 15, BLUE),
                              ("Heading 3", 12, NAVY)):
        h = doc.styles[name]
        h.font.name = "Calibri"
        h.font.size = Pt(size)
        h.font.color.rgb = color
        h.font.bold = True
    for section in doc.sections:
        footer_p = section.footer.paragraphs[0]
        footer_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        add_page_field(footer_p)


def h1(doc, text): doc.add_heading(text, level=1)
def h2(doc, text): doc.add_heading(text, level=2)

def p(doc, text, bold=False, italic=False):
    par = doc.add_paragraph()
    run = par.add_run(text)
    run.bold = bold
    run.italic = italic
    return par

def bullet(doc, text):
    return doc.add_paragraph(text, style="List Bullet")

def table(doc, headers, rows, widths=None):
    t = doc.add_table(rows=1, cols=len(headers))
    t.style = "Light Grid Accent 1"
    for i, htext in enumerate(headers):
        cell = t.rows[0].cells[i]
        cell.text = ""
        run = cell.paragraphs[0].add_run(htext)
        run.bold = True
    for row in rows:
        cells = t.add_row().cells
        for i, val in enumerate(row):
            cells[i].text = str(val)
    if widths:
        for i, w in enumerate(widths):
            for row in t.rows:
                row.cells[i].width = Cm(w)
    return t


def build_docx(arch_png):
    doc = Document()
    style_doc(doc)

    # Title page
    for _ in range(6):
        doc.add_paragraph()
    title = doc.add_paragraph()
    title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = title.add_run("CloudPath")
    r.font.size = Pt(40); r.font.bold = True; r.font.color.rgb = NAVY
    sub = doc.add_paragraph()
    sub.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = sub.add_run("QR fişinqdən bulud hesabının ələ keçirilməsinə qədər iki qatlı müdafiə sistemi")
    r.font.size = Pt(16); r.font.color.rgb = BLUE
    doc.add_paragraph()
    info = doc.add_paragraph()
    info.alignment = WD_ALIGN_PARAGRAPH.CENTER
    info.add_run("Layihə sənədi\nBEU Kiberinnovasiya 2026 — Fərdi iştirak\n14 dekabr 2026").font.size = Pt(12)
    doc.add_page_break()

    # 1. Layihəyə ümumi baxış
    h1(doc, "1. Layihəyə ümumi baxış")
    p(doc, "CloudPath iki qatlı müdafiə sistemidir. Birinci qat — QR-Guard — QR "
         "koddan çıxarılan linki səhifəni açmadan yoxlayır və nəticəni Azərbaycan "
         "dilində izah edir. İkinci və əsas qat — CloudPath analiz mühərriki — "
         "AWS hesabının ixrac edilmiş IAM konfiqurasiyasını offline rejimdə oxuyur, "
         "hücumçunun giriş əldə etdikdən sonra Administrator ola biləcəyi icazə "
         "zəncirlərini tapır, hər yolu sadə dildə izah edir, hazır qoruyucu "
         "siyasət (guardrail) yaradır və düzəliş tətbiq edildikdən sonra analizi "
         "yenidən işlədərək yolun bağlandığını sübut edir.")
    p(doc, "Layihə BEU «Kiberinnovasiya» 2026 müsabiqəsi üçün hazırlanıb; bütün "
         "test məlumatları sintetikdir və repoda yalnız uydurma hesablar var.")

    # 2. Problemın qoyuluşu
    h1(doc, "2. Problemın qoyuluşu")
    bullet(doc, "QR fişinq 2026-cı ildə sürətlə artır və giriş məlumatı oğurlamağın əsas yollarından biridir (Microsoft, ESET hesabatları).")
    bullet(doc, "Bulud hücumlarında oğurlanmış giriş məlumatları dəqiqələr ərzində administrator hüququna yüksəlir; 2026-cı ildə Sysdig-in təhlil etdiyi AWS hücumunda beləcə Lambda kodu injection yolu ilə irəliləmə olub.")
    bullet(doc, "Kiçik komandalar üçün hər icazə təkbaşına zərərsiz görünür; təhlükəli kombinasiya yalnız birlikdə görünür.")
    bullet(doc, "Mövcud alətlər (Prowler, PMapper, Cloudsplaining) var, amma giriş mərhələsini, düzəlişdən sonrakı sübutu və Azərbaycan dilində izahı bir yerdə birləşdirən azdır.")

    # 3. Məqsədlər
    h1(doc, "3. Layihənin məqsədləri")
    bullet(doc, "Hücumçunun girişindən Administrator statusuna qədər olan yolun tam zəncirini göstərmək (giriş mərhələsi daxil).")
    bullet(doc, "Hər tapıntını texniki olmayan auditoriya üçün Azərbaycan dilində izah etmək.")
    bullet(doc, "Hazır qoruyucu siyasət təklif etmək və onun effektsizliyini deyil, effektini sübut etmək üçün düzəlişdən sonra yenidən analiz.")
    bullet(doc, "Tam offline və təhlükəsiz işləmək: canlı açar tələb etmir, heç nəyi dəyişmir.")

    # 4. Təklif olunan həll
    h1(doc, "4. Təklif olunan həll")
    p(doc, "CloudPath iki qatı bir hekayədə birləşdirir:")
    bullet(doc, "QR-Guard: linki açmadan yoxlayır — yönləndirmə zənciri, domen yaşı, brend təqlidi, daxili IP-yə yönləndirmə (SSRF qoruması).")
    bullet(doc, "CloudPath: IAM ixracını oxuyur → hücum qrafı qurur → 16 qayda ilə yol tapır → tapıntı kartları + hazır Deny siyasəti → «Düzəlt» düyməsi → yenidən analiz → risk balı əvvəl/sonra.")
    p(doc, "İnteraktiv hücum təkrarı (replay) animasiyası hücum yolunu addım-addım göstərir — demo mərkəzidir.")
    p(doc, "İstifadəçi təcrübəsi: tapıntılar hesab (principal) və severity üzrə "
         "filtrlənib qruplaşdırılır; nəticələr JSON və ya Markdown hesabat kimi "
         "ixrac olunur (aktiv filtrlər hesabatda göstərilir); hər guardrail üçün "
         "əvvəl/sonra siyasət fərqi göstərilir; manual remediation tapıntıları "
         "avtomatik düzəliş kimi göstərilmir.")

    # 5. Sistem arxitekturası
    h1(doc, "5. Sistem arxitekturası")
    p(doc, "Sistem iki müstəqil komponentdən ibarətdir: oxuma-yönümlü Python backend "
         "(FastAPI) və React frontend. Backend heç vaxt AWS-ə qoşulmur; bütün "
         "məlumat istifadəçinin yüklədiyi JSON-dan gəlir. Arxitektura:")
    doc.add_picture(str(arch_png), width=Cm(16))
    doc.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
    p(doc, "Şəkil 1. CloudPath sistem arxitekturası.", italic=True)

    h2(doc, "5.1. Backend komponentləri")
    table(doc,
          ["Modul", "Vəzifə"],
          [
              ["parser.py", "IAM ixrac JSON-unu Account modelinə çevirir; Principal.can(action, resource) icazə sorğusu; NotAction/NotResource/iam:* nümunələri"],
              ["graph.py", "networkx DiGraph: principal → Lambda (can_update_code) → icra rolu (runs_as)"],
              ["rules/", "16 qayda: Lambda, PassRole (Lambda/EC2), CloudTrail, env-secret/S3/IMDSv1 (manual), AssumeRole, 7 IAM"],
              ["analyze.py", "Bütün qaydaları işlədib tapıntıları qaytarır; CLI: python -m cloudpath.analyze"],
              ["fixes.py", "Guardrail Deny siyasəti yaradır, nüsxəyə tətbiq edir, verify() ilə yenidən analiz"],
              ["scoring.py", "0–25 aralığında risk balı (xam: kritik=10, yüksək=5, orta=2) və risk_score_note"],
              ["viewmodel.py", "API üçün JSON: tapıntı + replay addımları + qraf görünüşü"],
              ["api.py", "FastAPI: /analyze, /verify, /samples, /results, /qr/check, /qr/decode"],
              ["qrguard/", "Link analizi (analyze.py), brend siyahısı (brands.py), SSRF qoruyucusu (net.py), QR şəkil oxuma (decode.py)"],
          ])

    h2(doc, "5.2. Frontend")
    p(doc, "React 18 + Vite + Tailwind CSS + Cytoscape.js. Səhifələr: ana səhifə "
         "(yükləmə + nümunə ssenarilər), /analiz (xülasə, qraf, tapıntı kartları), "
         "/replay/:id (addım-addım animasiya), /duzelis (əvvəl/sonra müqayisə, "
         "guardrail siyasətləri), /netice (ölçmə cədvəli), /qr-guard (link/şəkil "
         "yoxlaması).")

    # 6. Texnologiyalar
    h1(doc, "6. İstifadə olunan texnologiyalar")
    table(doc,
          ["Təbəqə", "Texnologiya"],
          [
              ["Backend", "Python 3.12, FastAPI, uvicorn, networkx, pydantic"],
              ["Frontend", "React 18, Vite 5, Tailwind CSS, Cytoscape.js, react-router-dom"],
              ["QR-Guard", "Python (urllib, Levenshtein-distance brend müqayisəsi), OpenCV/pyzbar (şəkil decode)"],
              ["Test", "pytest (198 test), FastAPI TestClient"],
              ["Sənədlər", "python-docx, python-pptx, Pillow (docs/build_documents.py)"],
          ])

    # 7. IAM analiz metodologiyası
    h1(doc, "7. IAM siyasət analizinin metodologiyası")
    bullet(doc, "Giriş: aws iam get-account-authorization-details çıxışı + istəyə görə aws lambda list-functions Functions siyahısı.")
    bullet(doc, "Hər principal (istifadəçi/rol) üçün bütün inline və managed siyasətlər yığılır; hər Statement Effect, Action/NotAction, Resource/NotResource, Condition ilə saxlanılır.")
    bullet(doc, "Principal.can(action, resource): şərtli Allow sayılır (müdafiəçi üçün ən pis hal), şərtsiz Deny hər şeyi üstələyir, Condition-lu Deny nəzərə alınmır.")
    bullet(doc, "Nümunələr düzgün şərh olunur: NotAction action siyahısı kimi yox, 'bunlar xaric hər şey' kimi; NotResource eyni məntiqdə resurs üçün; iam:* və arn:aws:iam::*:user/* kimi tip-geniş ARN-lər 'hər hansı resurs' sualına geniş sayılır.")
    bullet(doc, "is_effective_admin: tam admin, tam IAM nəzarəti (iam:*) və ya IAM-ı açıq qoyan NotAction — hədəf rol üçün adminlə eyni dərəcədə təhlükəlidir, çünki özünü admin edə bilər.")

    # 8. İmtiyaz yüksəlişi aşkarlanması
    h1(doc, "8. İmtiyaz yüksəlişi aşkarlanması")
    p(doc, "16 qayda üç qrupda:")
    h2(doc, "8.1. Lambda zəncirləri")
    bullet(doc, "LAMBDA-CODE-UPDATE: qeyri-admin principal admin-roletli Lambda-nın kodunu (və ya konfiqurasiyasını) dəyişə bilir — 2026 Sysdig hücumundakı yol.")
    bullet(doc, "LAMBDA-CONFIG-UPDATE: yalnız konfiqurasiya (layer, handler, mühit dəyişəni) — zərərli layer əlavə etmək kodu dəyişmədən icra etməyə kifayət edir.")
    bullet(doc, "PASSROLE-LAMBDA: iam:PassRole + lambda icazəsi + Lambda-ya etibar edən admin rol.")
    bullet(doc, "PASSROLE-EC2: iam:PassRole + ec2:RunInstances — yalnız etibar siyasəti ec2.amazonaws.com olan admin rollar üçün; instans profili ilə rolun açarları ələ keçirilir.")
    bullet(doc, "CLOUDTRAIL-EVASION: cloudtrail:StopLogging / DeleteTrail — monitorinq pozuntusu riski; reaches_admin=False olduğuna görə admin yüksəlməsi sayılmır və AssumeRole zəncirlərinə qatılmır.")
    bullet(doc, "ASSUME-ROLE-CHAIN: çoxaddımlı sts:AssumeRole zəncirləri — istifadəçi deploy rolunu götürür, rol Lambda-nı dəyişir, funksiya admin rolu ilə işləyir. Hər addım üçün həm trust, həm də çağıranın öz sts:AssumeRole icazəsi tələb olunur.")
    h2(doc, "8.2. Manual remediation qaydaları (Deny ilə bağlanmır)")
    bullet(doc, "LAMBDA-ENV-SECRETS: Lambda Functions[].Environment.Variables — yalnız DƏYİŞƏN ADLARI yoxlanılır (qiymətlər heç vaxt oxunmur/saxlanılmır/göstərilmir); adlar PASSWORD/TOKEN/SECRET/KEY tipli marker daşıyırsa tapıntı. Dəyəri silmək Lambda konfiqurasiyasını tələb edir — guardrail yaradılmır, verify() tapıntını bağlaya bilmir.")
    bullet(doc, "S3-PUBLIC-BUCKET: Buckets[] evidence — PublicAccessBlockConfiguration bayraqları və ya ictimai principal-a Allow verən bucket Policy. Məlumat yoxdursa susur; bucket config dəyişməlidir, Deny ilə bağlanmır.")
    bullet(doc, "EC2-IMDSV1: Reservations[].Instances[].MetadataOptions.HttpTokens=optional. required və ya sahə yoxdursa susur. IMDSv2-yə keçid instans config dəyişikliyidir — manual.")
    h2(doc, "8.3. IAM icazə qaydaları (data-driven)")
    p(doc, "Hər Spec: qeyri-admin principal müvafiq əməliyyat(lar)a '*' resursda sahibdirsə və "
         "hesabın qalan hissəsi buna imkan verirsə (məs. başqa admin istifadəçi var), tapıntı yaranır:")
    sev_az = {"critical": "Kritik", "high": "Yüksək", "medium": "Orta"}
    table(doc, ["Qayda ID", "Səviyyə", "Mekanizm"],
          [[r, sev_az[sv], mech] for r, mech, sv in RULES[-7:]])

    # 9. Hücum qrafı
    h1(doc, "9. Hücum qrafı və vizuallaşdırma")
    p(doc, "build_graph() principal-ları, Lambda funksiyalarını və icra rollarını "
         "networkx qrafına salır. Frontend qrafı Cytoscape.js ilə çəkir: mavi = "
         "istifadəçi, bənövşəyi = rol, narıncı = Lambda, qırmızı = tapılan hücum "
         "yolu, boz = normal icazə. Tapıntı üzrə admin sonluğu 'Administrator' "
         "düyünü əlavə olunur.")

    # 10. Replay
    h1(doc, "10. Hücum təkrarı (replay)")
    p(doc, "Hər tapıntı viewmodel.py-də ordered addımlara (source → target, "
         "növ, Azərbaycan dilində caption) çevrilir. /replay/:id səhifəsi animasiya "
         "ilə addımları növbə ilə işıqlandırır (sarı = keçilmiş, qırmızı = qalan), "
         "sürət seçimi (1x/2x) və addım nəzarəti var.")

    # 11. Düzəliş və yoxlama
    h1(doc, "11. Avtomatik düzəliş və yoxlama")
    bullet(doc, "fixes.fix_policy(): hər tapıntı üçün açıq Deny sənədi yaradır — Deny bütün Allow-ları üstələyir, buna görə təhlükəsiz containment addımıdır.")
    bullet(doc, "apply_fixes(): guardrail-i 'cloudpath-guardrail' inline siyasəti kimi nüsxəyə əlavə edir; orijinal JSON dəyişmir.")
    bullet(doc, "verify(): əvvəl → düzəliş → sonra analiz. Nəticə risk balı əvvəl/sonra və qalan tapıntıları göstərir; frontend /duzelis səhifəsində hər iki qrafı müqayisə edir.")
    bullet(doc, "Daimi həll tövsiyəsi: icazəni silmək və ya dar resursa/şərtə məhdudlaşdırmaq — guardrail qanuni iş prosesini də dayandıra bilər, bu xəbərdarlıq hər tövsiyədə var.")

    # 12. Risk scoring
    h1(doc, "12. Risk balı")
    p(doc, "risk_score 0–25 aralığındadır və tamreqimlidir. Xam bal = kritik×10 + "
         "yüksək×5 + orta×2; 15-ə qədər tam, üstü yarı qiymətlə, 35 xalda 25-ə "
         "doyur. Bal yalnız alətin qaydalarının gördüyü yolları sayır; API "
         "summary'də 'rules_checked' (16), 'risk_score' və audit üçün 'raw_score' "
         "qaytarılır və UI-da balın altında izah göstərilir.")

    # 13. QR-Guard
    h1(doc, "13. QR-Guard (1-ci qat)")
    bullet(doc, "POST /qr/check: linki redaktə etmədən yoxlayır — sxem, domen, brend təqlidi (Levenshtein + yerli brend siyahısı: AWS, Microsoft, Google, Okta və banklar), ünvan quruluşu, .xyz kimi şübhəli TLD-lər.")
    bullet(doc, "POST /qr/decode: QR şəkil yükləyib (OpenCV/pyzbar) içindəki linki çıxarır və eyni yoxlamadan keçirir; link http/https deyilsə rədd edir.")
    bullet(doc, "live=true yalnız domen yaşı və yönləndirmə zənciri üçün şəbəkə sorğusu göndərir; SSRF qoruyucusu daxili/private IP-ləri bloklayır. Canlı rejim susmaya görə sönülüdür; yalnız ALLOW_LIVE=1 açır.")
    bullet(doc, "Nəticə Azərbaycan dilində sadə izah + zərərsizləşdirilmiş link göstərimi (hxxps://..., [.] ilə).")

    # 14. Testlər və nəticələr
    h1(doc, "14. Testlər və nəticələr")
    p(doc, "pytest: 198/198 keçir. /results endpoint-i sintetik ssenarilər üzrə "
         "canlı ölçmə verir:")
    table(doc,
          ["Ssenari", "Tapılan yol", "Risk əvvəl", "Risk sonra", "Yol bağlandı?"],
          [
              ["A (Lambda privesc)", "1 (LAMBDA-CODE-UPDATE)", "10", "0", "Bəli"],
              ["B (IAM icazələri)", "3 (PASSROLE-LAMBDA, IAM-PUT-USER-POLICY, IAM-CREATE-ACCESS-KEY)", "20", "0", "Bəli"],
              ["C (təmiz)", "0", "0", "0", "Təmiz"],
              ["D (AssumeRole zənciri)", "2 (LAMBDA-CODE-UPDATE + ASSUME-ROLE-CHAIN)", "18", "0", "Bəli"],
              ["E (trust var, icazə yox)", "1 (LAMBDA-CODE-UPDATE); zəncir yox", "10", "0", "Bəli"],
          ])
    p(doc, "QR-Guard test seti: 20/20 benign düzgün, 20/20 şübhəli tutulan, 0 "
         "yanlış müsbət, 0 buraxılmış. Detallar: docs/RESULTS.md.")

    # 15. Təhlükəsizlik yanaşması
    h1(doc, "15. Təhlükəsizlik yanaşması")
    bullet(doc, "Repoda yalnız sintetik məlumat var; real açar və ixrac yoxdur (.gitignore qoruyur).")
    bullet(doc, "Alət read-only və offline-dir; düzəliş yalnız yaddaşdakı nüsxədədir.")
    bullet(doc, "API gövdə limiti 5 MB, CORS whitelist, ALLOW_LIVE susmaya görə sönülüdür (yalnız =1 açır).")
    bullet(doc, "QR-Guard səhifəni açmır, JavaScript icra etmir, daxili IP-lərə sorğunu bloklayır.")
    bullet(doc, "Frontend-in şrift və ikonları lokal host olunur (fonts/); CDN asılılığı yoxdur — səhifə tam offline işləyir.")
    bullet(doc, "Yükləmə sahəsində real AWS açarlarını yükləməmə xəbərdarlığı göstərilir; analiz lokal backend tərəfindən aparılır.")

    # 16. Məhdudiyyətlər
    h1(doc, "16. Məlum məhdudiyyətlər")
    for item in [
        "Permission boundary-lər dəqiq qiymətləndirilmir.",
        "AWS Organizations SCP siyasətləri qiymətləndirilmir (ixracda yoxdur).",
        "Resurs əsaslı siyasətlər (bucket/key/Lambda resource policy) oxunmur — yalnız identity-based.",
        "IAM Condition qiymətləndirməsi dəqiq deyil (Condition-lu Allow sayılır, Condition-lu Deny nəzərə alınmır).",
        "Cross-account icazə modelləri modellaşdırılmır.",
        "Alət tam AWS IAM simulatoru deyil və bütün mümkün yüksəlmə yollarını tutduğunu iddia etmir.",
        "Test datası sintetikdir; real AWS ixracı ilə yoxlama hələ aparılmayıb. CloudSplaining 0.9.1 ilə müqayisə docs/comparison/ sübutları ilə aparılıb (bax docs/RESULTS.md); PMapper canlı AWS hesabı tələb etdiyi üçün icra olunmayıb.",
    ]:
        bullet(doc, item)

    # 17. Gələcək təkmilləşdirmələr
    h1(doc, "17. Gələcək təkmilləşdirmələr")
    bullet(doc, "Real IAM ixracı ilə canlı yoxlama (sahibinin razılığı ilə).")
    bullet(doc, "CloudSplaining/PMapper ilə real hesab üzərində müqayisə (hazırda yalnız sintetik fixture-lərlə aparılıb).")
    bullet(doc, "AWS Organizations SCP, permission boundary və resurs əsaslı siyasətlərin dəqiq modelləşdirilməsi.")
    bullet(doc, "Demo video və rəsmi DOCX şablonu.")

    # 18. Yekun
    h1(doc, "18. Yekun")
    p(doc, "CloudPath giriş oğurlanması ilə administrator ələ keçirilməsi arasındakı "
         "məsafəni görünən edir: yolu tapır, izah edir, düzəldir və düzəlişi sübut "
         "edir. Tam offline işləməsi və Azərbaycan dilində çıxısı onu kiçik "
         "komandalar üçün praktik müdafiə alətinə çevirir.")

    doc.save(DOCS / "CloudPath_Project_Document.docx")
    print("wrote", DOCS / "CloudPath_Project_Document.docx")


# ---------------------------------------------------------------------------
# PPTX helpers
# ---------------------------------------------------------------------------

def slide_base(prs, title=None, subtitle=None):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    bg = slide.background
    fill = bg.fill
    fill.solid()
    fill.fore_color.rgb = P_NAVY
    if title:
        tb = slide.shapes.add_textbox(Inches(0.5), Inches(0.3), Inches(12.3), Inches(0.9))
        tf = tb.text_frame
        tf.word_wrap = True
        r = tf.paragraphs[0].add_run()
        r.text = title
        r.font.size = PPt(32); r.font.bold = True; r.font.color.rgb = P_WHITE
    if subtitle:
        tb = slide.shapes.add_textbox(Inches(0.5), Inches(1.15), Inches(12.3), Inches(0.5))
        r = tb.text_frame.paragraphs[0].add_run()
        r.text = subtitle
        r.font.size = PPt(16); r.font.color.rgb = P_GREY
    # footer line
    line = slide.shapes.add_textbox(Inches(0.5), Inches(7.05), Inches(12.3), Inches(0.4))
    r = line.text_frame.paragraphs[0].add_run()
    r.text = "CloudPath · BEU Kiberinnovasiya 2026"
    r.font.size = PPt(10); r.font.color.rgb = P_GREY
    return slide


def add_bullets(slide, items, left=0.6, top=1.7, width=12.2, height=5.1, size=18):
    tb = slide.shapes.add_textbox(Inches(left), Inches(top), Inches(width), Inches(height))
    tf = tb.text_frame
    tf.word_wrap = True
    for i, item in enumerate(items):
        par = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        par.space_after = PPt(10)
        if isinstance(item, tuple):
            text, lvl = item
        else:
            text, lvl = item, 0
        r = par.add_run()
        r.text = ("• " if lvl == 0 else "– ") + text
        r.font.size = PPt(size - lvl * 2)
        r.font.color.rgb = P_WHITE if lvl == 0 else P_GREY
    return tb


def add_table_slide(slide, headers, rows, left=0.6, top=1.7, width=12.2, height=5.0, size=14):
    cols, rws = len(headers), len(rows) + 1
    shape = slide.shapes.add_table(rws, cols, Inches(left), Inches(top), Inches(width), Inches(height))
    tbl = shape.table
    for j, htext in enumerate(headers):
        cell = tbl.cell(0, j)
        cell.fill.solid(); cell.fill.fore_color.rgb = P_BLUE
        cell.text = ""
        r = cell.text_frame.paragraphs[0].add_run(); r.text = htext
        r.font.size = PPt(size); r.font.bold = True; r.font.color.rgb = P_WHITE
    for i, row in enumerate(rows, start=1):
        for j, val in enumerate(row):
            cell = tbl.cell(i, j)
            cell.fill.solid()
            cell.fill.fore_color.rgb = P_LIGHT if i % 2 else P_WHITE
            cell.text = ""
            r = cell.text_frame.paragraphs[0].add_run(); r.text = str(val)
            r.font.size = PPt(size - 1); r.font.color.rgb = P_NAVY
    return shape


def build_pptx(arch_png):
    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)

    # 1. Title
    s = slide_base(prs)
    tb = s.shapes.add_textbox(Inches(0.8), Inches(2.4), Inches(11.7), Inches(2.6))
    tf = tb.text_frame; tf.word_wrap = True
    r = tf.paragraphs[0].add_run(); r.text = "CloudPath"
    r.font.size = PPt(72); r.font.bold = True; r.font.color.rgb = P_WHITE
    p2 = tf.add_paragraph(); r = p2.add_run()
    r.text = "QR fişinqdən bulud hesabının ələ keçirilməsinə qədər iki qatlı müdafiə"
    r.font.size = PPt(26); r.font.color.rgb = P_GREY
    p3 = tf.add_paragraph(); r = p3.add_run()
    r.text = "BEU Kiberinnovasiya 2026 · Fərdi iştirak · 14 dekabr 2026"
    r.font.size = PPt(16); r.font.color.rgb = P_BLUE

    # 2. Problem
    s = slide_base(prs, "Problem", "Niyə bu layihə lazımdır?")
    add_bullets(s, [
        "QR fişinq 2026-da sürətlə artır — giriş oğurlamağın əsas yolu",
        "Oğurlanmış giriş → dəqiqələr içində Administrator hüququ",
        "2026 Sysdig analizi: Lambda kodu injection ilə AWS hücumu",
        "Kiçik komandalar icazə kombiniyalarını görə bilmir",
        "Oxşar alətlər var (Prowler, PMapper) — 'ilk' demirik; fərq: giriş mərhələsi + sübutlu düzəliş + Azərbaycan dili",
    ])

    # 3. Məqsədlər
    s = slide_base(prs, "Layihənin məqsədləri")
    add_bullets(s, [
        "Girişdən Administrator statusuna qədər tam yol zəncirini göstərmək",
        "Hər tapıntını Azərbaycan dilində sadə izah etmək",
        "Hazır qoruyucu siyasət + düzəlişdən sonra sübut (verify)",
        "Tam offline, read-only, real açar tələb etmədən",
        "Demo: 3 dəqiqəlik canlı trình",
    ])

    # 4. Həll
    s = slide_base(prs, "Təklif olunan həll", "İki qat, bir hekayə")
    add_bullets(s, [
        ("QR-Guard (1-ci qat):", 0),
        ("QR linkini səhifəni açmadan yoxlayır: yönləndirmə, domen yaşı, brend təqlidi, SSRF qoruması", 1),
        ("CloudPath (2-ci qat):", 0),
        ("IAM ixracı → hücum qrafı → 16 qayda → tapıntılar + hazır Deny / manual remediation → 'Düzəlt' → yenidən analiz → risk balı əvvəl/sonra", 1),
        ("Replay: hücum yolunun addım-addım animasiyası", 0),
        ("UX: filtr/qruplaşdırma, JSON+Markdown hesabat ixracı, əvvəl/sonra siyasət fərqi", 0),
    ])

    # 5. Arxitektura
    s = slide_base(prs, "Sistem arxitekturası")
    s.shapes.add_picture(str(arch_png), Inches(0.6), Inches(1.5), width=Inches(12.1))

    # 6. Analiz mühərriki
    s = slide_base(prs, "Analiz mühərriki", "cloudpath/ — read-only, offline")
    add_bullets(s, [
        "parser.py — get-account-authorization-details → Account modeli; can(action, resource)",
        "graph.py — networkx: principal → Lambda → icra rolu",
        "rules/ — 16 qayda; analyze.py — icra; scoring.py — risk balı",
        "fixes.py — Deny guardrail + verify() (yenidən analiz)",
        "viewmodel.py — tapıntı + replay addımları + qraf JSON-u",
        "api.py — FastAPI: /analyze /verify /samples /results /qr/check /qr/decode",
    ])

    # 7. Qaydalar cədvəli
    s = slide_base(prs, "İmtiyaz yüksəlişi qaydaları", "16 qayda — Lambda, PassRole, CloudTrail, AssumeRole, manual remediation, 7 IAM")
    rows = [[r, {"critical": "Kritik", "high": "Yüksək"}[sv]] for r, _, sv in RULES]
    add_table_slide(s, ["Qayda", "Səviyyə"], rows, height=5.0, size=13)

    # 8. Hücum qrafı
    s = slide_base(prs, "Hücum qrafı", "Cytoscape.js vizuallaşdırması")
    add_bullets(s, [
        "Düyünlər: istifadəçi (mavi), rol (bənövşəyi), Lambda (narıncı), Administrator (qırmızı)",
        "Qırmızı zəncir = tapılan aktiv yüksəlmə yolu; boz = normal icazə",
        "Hər tapıntı öz yolunu qrafda işıqlandırır",
        "Qraf tam frontend-də hesablanır, şəbəkə tələb olunmur",
    ])

    # 9. Replay
    s = slide_base(prs, "Hücum təkrarı (Replay)", "/replay/:id — addım-addım animasiya")
    add_bullets(s, [
        "Addım 1: hücumçu Lambda kodunu/konfiqurasiyasını dəyişir",
        "Addım 2: funksiya admin rolu ilə işləyir",
        "Addım 3: dəyişdirilmiş kod admin hüquqları ilə icra olunur",
        "Sarı = keçilmiş addım, qırmızı = qalan; 1x/2x sürət, addım nəzarəti",
        "Texniki olmayan dinləyici üçün də anlaşıqlı vizual hekayə",
    ])

    # 10. Fix + verify
    s = slide_base(prs, "Düzəliş və sübut", "'Düzəlt və yenidən yoxla'")
    add_bullets(s, [
        "fixes.py hər tapıntıya açıq Deny 'cloudpath-guardrail' siyasəti yaradır",
        "Düzəliş yaddaşdakı nüsxəyə tətbiq olunur — orijinal dəyişmir",
        "verify() eyni analizi yenidən işlədır: yol bağlanır, bal düşür",
        "Nəticə: 10 → 0 (A), 20 → 0 (B) — sübut edilmiş containment",
        "Xəbərdarlıq: guardrail qanuni işə də təsir edə bilər; daimi həll = icazəni daraltmaq",
    ])

    # 11. Risk scoring
    s = slide_base(prs, "Risk balı", "0–25 aralığı · xam: kritik=10, yüksək=5, orta=2")
    add_bullets(s, [
        "Bal 0–25 aralığındadır: xam 15-ə qədər tam, üstü yarı qiymətlə, 35 xam = 25",
        "Bal yalnız alətin 16 qaydasının gördüyü yolları sayır",
        "API 'rules_checked' və 'risk_score_note' qaytarır",
        "UI-da balın altında göstərilir: 'bal 0 = yalnız bu qaydalara görə yol yoxdur'",
        "Dürüstlük: tam AWS simulatoru deyil, permission boundary/SCP qiymətləndirilmir",
    ])

    # 12. QR-Guard
    s = slide_base(prs, "QR-Guard", "1-ci qat — giriş mərhələsi")
    add_bullets(s, [
        "POST /qr/check — linki açmadan: sxem, domen yaşı, brend təqlidi (Levenshtein), TLD, ünvan quruluşu",
        "POST /qr/decode — QR şəkildən link çıxarır (OpenCV), eyni yoxlama",
        "Səhifə açılmır, JS icra edilmir, daxili IP-lər bloklanır (SSRF)",
        "Nəticə: Azərbaycan dilində izah + zərərsizləşdirilmiş link",
        "Test: 20/20 benign, 20/20 şübhəli tutulan",
        "Dəqiq: test dəsti sintetikdir və qaydaları yazan şəxslə eynidir — müstəqil benchmark deyil",
        "Live rejim susmaya görə bağlı (ALLOW_LIVE=1)",
    ])

    # 13. Nəticələr
    s = slide_base(prs, "Testlər və nəticələr", "docs/RESULTS.md — canlı ölçmə")
    add_table_slide(s,
                    ["Ssenari", "Tapılan", "Risk əvvəl", "Risk sonra"],
                    [["A — Lambda", "1", "10", "0"],
                     ["B — IAM", "3", "20", "0"],
                     ["C — təmiz", "0", "0", "0"],
                     ["D — AssumeRole", "2", "18", "0"],
                     ["E — trust only", "1", "10", "0"]],
                    height=2.4, size=16)
    tb = s.shapes.add_textbox(Inches(0.6), Inches(4.6), Inches(12.2), Inches(2.2))
    tf = tb.text_frame; tf.word_wrap = True
    for i, txt in enumerate([
        "• pytest: 198/198 keçir",
        "• /results endpoint-i hər sorğuda canlı verify() hesablayır",
        "• B ssenarisində düzgün scope-lu istifadəçilər yanlış müsbət vermir",
    ]):
        par = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        r = par.add_run(); r.text = txt; r.font.size = PPt(18); r.font.color.rgb = P_WHITE

    # 14. Məhdudiyyətlər
    s = slide_base(prs, "Məhdudiyyətlər", "Dürüst hesabat")
    add_bullets(s, [
        "Permission boundary, SCP, resurs əsaslı siyasətlər dəqiq qiymətləndirilmir",
        "IAM Condition qeyri-dəqiq (Allow sayılır, Deny nəzərə alınmır)",
        "Cross-account modellər yoxdur",
        "Test datası sintetikdir (QR dəsti qaydaları yazan şəxslə eyni şəxs tərəfindən); real ixracla yoxlama qalıb; CloudSplaining müqayisəsi var, PMapper icra olunmayıb",
        "Bütün mümkün yüksəlmə yollarını tutduğunu iddia etmirik",
    ])

    # 15. Yekun
    s = slide_base(prs, "Yekun")
    tb = s.shapes.add_textbox(Inches(0.8), Inches(2.6), Inches(11.7), Inches(3.0))
    tf = tb.text_frame; tf.word_wrap = True
    for i, (txt, sz, col) in enumerate([
        ("Yolu tapır → izah edir → düzəldir → sübut edir", 30, P_WHITE),
        ("Tam offline · real açar lazım deyil · Azərbaycan dilində", 20, P_GREY),
        ("Təşəkkürlər!", 40, P_BLUE),
    ]):
        par = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        r = par.add_run(); r.text = txt; r.font.size = PPt(sz); r.font.bold = (i == 2)
        r.font.color.rgb = col

    prs.save(DOCS / "CloudPath_Presentation.pptx")
    print("wrote", DOCS / "CloudPath_Presentation.pptx")


if __name__ == "__main__":
    arch = build_architecture_png()
    print("wrote", arch)
    build_docx(arch)
    build_pptx(arch)
