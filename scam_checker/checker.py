"""Rule-based Vietnamese scam-message screening, hardened edition.

Runs fully offline. Patterns cover Vietnamese with and without diacritics
across the scam families common in Vietnam: fake banks and authorities,
OTP theft, urgent transfers, delivery and e-commerce refunds, prizes,
easy jobs, guaranteed-return investment, fast loans, threats, look-alike
and shortened links, APK installs, screen sharing, QR/NFC tricks, and
impersonated relatives or bosses borrowing money.

Each signal has a weight; the score is capped at 100. Dangerous
combinations (OTP + urgency, authority + threat, strange link + fee)
push the result to the highest level. The result explains warning signs
in plain Vietnamese and gives safe next steps. It never claims certainty.
"""

import re
import unicodedata

SIGNALS = [
    ("otp_password", 35,
     "Tin nhắn xin mã OTP, mật khẩu, mã PIN, CVV hoặc số thẻ. "
     "Ngân hàng thật không bao giờ xin các mã này.",
     [r"\botp\b", r"ma xac thuc", r"mã xác thực", r"mat khau", r"mật khẩu",
      r"ma pin", r"mã pin", r"\bcvv\b", r"so the", r"số thẻ",
      r"so cccd", r"số cccd", r"can cuoc cong dan", r"căn cước công dân"]),
    ("urgent_transfer", 25,
     "Hối chuyển tiền gấp hoặc chuyển vào tài khoản an toàn, "
     "không cho thời gian suy nghĩ.",
     [r"chuyen (tien|khoan) ngay", r"chuyển (tiền|khoản) ngay",
      r"tai khoan an toan", r"tài khoản an toàn",
      r"trong vong \d+ (phut|gio)", r"trong vòng \d+ (phút|giờ)",
      r"chuyen gap", r"chuyển gấp", r"muon tien gap", r"mượn tiền gấp"]),
    ("fee_payment", 20,
     "Yêu cầu đóng phí lạ: phí xác minh, phí rút tiền, phí hải quan, "
     "phí nhận thưởng hoặc phí giải ngân.",
     [r"phi xac minh", r"phí xác minh", r"phi rut tien", r"phí rút tiền",
      r"phi hai quan", r"phí hải quan", r"phi nhan thuong",
      r"phí nhận thưởng", r"phi giai ngan", r"phí giải ngân",
      r"nop phi truoc", r"nộp phí trước", r"dong phi", r"đóng phí"]),
    ("fake_authority", 20,
     "Xưng danh ngân hàng, công an, tòa án, thuế, bảo hiểm xã hội, "
     "điện lực, VNeID hoặc phạt nguội qua tin nhắn.",
     [r"ngan hang thong bao", r"ngân hàng thông báo", r"cong an",
      r"công an", r"toa an", r"tòa án", r"vien kiem sat", r"viện kiểm sát",
      r"co quan thue", r"cơ quan thuế", r"bao hiem xa hoi",
      r"bảo hiểm xã hội", r"\bbhxh\b", r"dien luc", r"điện lực", r"\bevn\b",
      r"\bvneid\b", r"phat nguoi", r"phạt nguội", r"canh sat giao thong",
      r"cảnh sát giao thông"]),
    ("fake_delivery_ecommerce", 15,
     "Giả giao hàng hoặc sàn thương mại điện tử: hoàn tiền đơn hàng, "
     "đơn bị giữ, xác nhận nhận hàng qua link lạ.",
     [r"\bghn\b", r"\bghtk\b", r"viettel post", r"hoan tien don hang",
      r"hoàn tiền đơn hàng", r"don hang bi giu", r"đơn hàng bị giữ",
      r"shopee.*hoan tien", r"shopee.*hoàn tiền", r"lazada.*hoan tien",
      r"tiki.*hoan tien", r"xac nhan nhan hang", r"xác nhận nhận hàng"]),
    ("prize_easy_job", 20,
     "Hứa trúng thưởng, tặng quà, khảo sát nhận tiền, việc nhẹ lương cao "
     "hoặc cộng tác viên bấm like, đánh giá đơn kiếm tiền.",
     [r"trung thuong", r"trúng thưởng", r"tang qua mien phi",
      r"tặng quà miễn phí", r"khao sat nhan tien", r"khảo sát nhận tiền",
      r"viec nhe luong cao", r"việc nhẹ lương cao", r"cong tac vien",
      r"cộng tác viên", r"like.*kiem tien", r"like.*kiếm tiền",
      r"danh gia don", r"đánh giá đơn", r"lam nhiem vu nhan tien",
      r"làm nhiệm vụ nhận tiền"]),
    ("investment_loan", 20,
     "Đầu tư cam kết lợi nhuận, crypto/forex lãi chắc chắn, vay tiền "
     "online giải ngân nhanh hoặc nâng hạn mức thẻ qua link lạ.",
     [r"cam ket loi nhuan", r"cam kết lợi nhuận", r"lai chac chan",
      r"lãi chắc chắn", r"dau tu.*loi nhuan", r"đầu tư.*lợi nhuận",
      r"\bcrypto\b.*lai", r"\bforex\b", r"vay tien online",
      r"vay tiền online", r"giai ngan nhanh", r"giải ngân nhanh",
      r"nang han muc the", r"nâng hạn mức thẻ", r"vay khong can the chap",
      r"vay không cần thế chấp"]),
    ("threat", 20,
     "Đe dọa khóa tài khoản, khóa SIM, bắt giữ, truy tố, phong tỏa "
     "hoặc cắt điện nước để gây hoảng sợ.",
     [r"khoa tai khoan", r"khóa tài khoản", r"khoa sim", r"khóa sim",
      r"bat giu", r"bắt giữ", r"truy to", r"truy tố", r"phong toa",
      r"phong tỏa", r"cat dien", r"cắt điện", r"cat nuoc", r"cắt nước",
      r"lenh bat", r"lệnh bắt"]),
    ("suspicious_link", 20,
     "Đường link rút gọn, tên miền lạ, link chứa địa chỉ IP, tên miền "
     "gần giống thương hiệu thật hoặc link tải file cài đặt.",
     [r"bit\.ly", r"tinyurl", r"shorturl", r"rb\.gy", r"cutt\.ly",
      r"https?://\d{1,3}(\.\d{1,3}){3}",
      r"https?://[^\s]*\.(xyz|top|click|online|site|vip|live|buzz)\b",
      r"https?://[^\s]*\.apk\b",
      r"(vietcombank|techcombank|bidv|agribank|mbbank|vpbank|acb)"
      r"[-.][a-z0-9-]+\.(com|vn|net|online|site|xyz)"]),
    ("install_app", 25,
     "Yêu cầu cài ứng dụng lạ, file APK, chia sẻ màn hình, bật trợ năng, "
     "quét mã QR lạ hoặc chạm NFC.",
     [r"cai (ung dung|app)", r"cài (ứng dụng|app)", r"file apk",
      r"tai file.*apk", r"tải file.*apk", r"chia se man hinh",
      r"chia sẻ màn hình", r"anydesk", r"teamviewer", r"ultraviewer",
      r"bat tro nang", r"bật trợ năng", r"quet ma qr", r"quét mã qr",
      r"cham nfc", r"chạm nfc", r"dieu khien tu xa", r"điều khiển từ xa"]),
    ("impersonation", 20,
     "Giả người thân, bạn bè hoặc sếp mượn tiền gấp, nói tài khoản bị "
     "hack, hoặc gọi video lạ giống người quen.",
     [r"tai khoan.*bi hack", r"tài khoản.*bị hack", r"me oi.*chuyen",
      r"mẹ ơi.*chuyển", r"con dang can tien", r"con đang cần tiền",
      r"sep.*chuyen khoan", r"sếp.*chuyển khoản", r"video call.*chuyen tien",
      r"video call.*chuyển tiền", r"deepfake"]),
    ("secrecy_personal_number", 10,
     "Dùng số điện thoại cá nhân thay tổng đài, nhắn qua ứng dụng chat "
     "xưng cơ quan, hoặc dặn giữ bí mật không nói với ai.",
     [r"lien he so 0\d{9}", r"liên hệ số 0\d{9}", r"goi ngay 0\d{9}",
      r"gọi ngay 0\d{9}", r"giu bi mat", r"giữ bí mật",
      r"khong noi voi ai", r"không nói với ai",
      r"(zalo|telegram|whatsapp).*(cong an|ngan hang|toa an)",
      r"(zalo|telegram|whatsapp).*(công an|ngân hàng|tòa án)"]),
]

# International scam families (English), merged into the same scoring.
SIGNALS += [
    ("fake_bank_support_en", 20,
     "Giả ngân hàng, PayPal, Amazon, Apple hoặc Microsoft hỗ trợ kỹ thuật.",
     [r"paypal.*(locked|suspended|verify)", r"amazon.*(refund|suspended|verify)",
      r"apple.*(locked|verify|support)", r"microsoft.*(support|virus|refund)",
      r"bank account.*(locked|suspended|frozen)", r"unusual activity.*verify"]),
    ("tax_customs_en", 20,
     "Giả cơ quan thuế, hải quan hoặc bưu điện đòi đóng phí.",
     [r"\birs\b", r"\bhmrc\b", r"tax refund", r"customs fee",
      r"(usps|fedex|dhl|ups).*(fee|held|delivery failed|redeliver)",
      r"package.*(held|customs|fee)"]),
    ("giftcard_wire_en", 25,
     "Đòi thanh toán bằng thẻ quà tặng, chuyển khoản dây hoặc ứng dụng tiền mặt.",
     [r"gift card", r"wire transfer", r"\bzelle\b", r"\bvenmo\b",
      r"cash app", r"pay.*bitcoin.*immediately", r"send.*crypto.*now"]),
    ("investment_romance_en", 20,
     "Đầu tư crypto cam kết lời, lừa tình cảm hoặc việc làm nhiệm vụ kiếm tiền.",
     [r"guaranteed (profit|return)", r"crypto.*double your",
      r"pig butchering", r"task.*earn.*commission", r"work from home.*earn",
      r"romance.*send money", r"investment.*risk.free"]),
    ("account_otp_en", 25,
     "Xin mã xác thực 2FA/OTP hoặc dọa khóa, đóng tài khoản.",
     [r"(verification|security|2fa) code", r"share.*code.*verify",
      r"account.*(will be|has been) (closed|suspended|locked)",
      r"verify your account.*immediately", r"confirm your password"]),
    ("remote_qr_sim_en", 20,
     "Điều khiển máy từ xa, quét QR thanh toán lạ, đổi SIM/eSIM hoặc giọng AI giả người thân.",
     [r"remote access", r"scan.*qr.*pay", r"esim.*activat", r"sim swap",
      r"ai voice", r"grandma.*send money", r"mom.*emergency.*money"]),
]

# Global scam families: core warning signs in major world languages
# (Spanish, Portuguese, French, German, Chinese, Japanese, Korean, Hindi).
SIGNALS += [
    ("global_otp_lock", 30,
     "Xin mã OTP/mật khẩu hoặc dọa khóa tài khoản (đa ngôn ngữ).",
     [r"código de verificación", r"contraseña", r"cuenta bloqueada",
      r"código de verificação", r"senha", r"conta bloqueada",
      r"code de vérification", r"mot de passe", r"compte bloqué",
      r"bestätigungscode", r"passwort", r"konto gesperrt",
      r"验证码", r"密码", r"账户.*冻结", r"账户.*锁定",
      r"認証コード", r"パスワード", r"アカウント.*凍結",
      r"인증번호", r"비밀번호", r"계좌.*정지",
      r"ओटीपी", r"पासवर्ड", r"खाता.*बंद"]),
    ("global_money_fee", 25,
     "Hối chuyển tiền gấp hoặc đóng phí giao hàng, hải quan, thuế (đa ngôn ngữ).",
     [r"transferencia urgente", r"pagar.*aduana", r"tarifa de entrega",
      r"transferência urgente", r"pagar.*alfândega", r"taxa de entrega",
      r"virement urgent", r"frais de douane", r"frais de livraison",
      r"dringende überweisung", r"zollgebühr", r"versandgebühr",
      r"紧急转账", r"海关费", r"快递费", r"缴纳.*费用",
      r"緊急.*振込", r"関税", r"配送料",
      r"긴급.*송금", r"관세", r"배송비",
      r"तुरंत.*पैसे", r"कस्टम शुल्क", r"डिलीवरी शुल्क"]),
    ("global_prize_invest", 20,
     "Trúng thưởng hoặc đầu tư cam kết lợi nhuận (đa ngôn ngữ).",
     [r"ganaste", r"premio", r"inversión.*ganancia garantizada",
      r"você ganhou", r"prêmio", r"investimento.*lucro garantido",
      r"vous avez gagné", r"prix", r"investissement.*profit garanti",
      r"sie haben gewonnen", r"gewinn", r"garantierte rendite",
      r"中奖", r"保证收益", r"稳赚",
      r"当選", r"必ず儲かる", r"保証.*利益",
      r"당첨", r"수익 보장", r"확정 수익",
      r"इनाम जीता", r"गारंटी.*मुनाफा"]),
    ("global_authority_app", 20,
     "Giả ngân hàng/cơ quan nhà nước hoặc đòi cài app, điều khiển từ xa (đa ngôn ngữ).",
     [r"banco.*verificar", r"policía", r"instalar.*aplicación",
      r"banco.*verificar", r"polícia", r"instalar.*aplicativo",
      r"banque.*vérifier", r"police", r"installer.*application",
      r"bank.*verifizieren", r"polizei", r"app installieren",
      r"银行.*验证", r"公安", r"下载.*应用", r"远程控制",
      r"銀行.*確認", r"警察", r"アプリ.*インストール",
      r"은행.*인증", r"경찰", r"앱.*설치",
      r"बैंक.*सत्यापन", r"पुलिस", r"ऐप.*इंस्टॉल"]),
]

# Combinations that force the highest level regardless of total score.
DANGEROUS_COMBOS = [
    {"otp_password", "urgent_transfer"},
    {"otp_password", "fake_authority"},
    {"fake_authority", "threat"},
    {"suspicious_link", "fee_payment"},
    {"install_app", "otp_password"},
    {"impersonation", "urgent_transfer"},
]

# Obfuscation hardening: scammers insert punctuation, symbols and random
# characters between letters to evade keyword filters, and hide links in
# strange domains. Squash the text to plain letters and search again.
SQUASH_KEYWORDS = [
    ("noptien", 25, "Nội dung bị chèn ký tự lạ để giấu yêu cầu nộp tiền."),
    ("chuyentien", 25, "Nội dung bị chèn ký tự lạ để giấu yêu cầu chuyển tiền."),
    ("baohiem", 10, "Nhắc tới bảo hiểm trong tin nhắn bị làm rối chữ."),
    ("trungthuong", 20, "Nội dung bị chèn ký tự lạ để giấu chuyện trúng thưởng."),
    ("otp", 30, "Nội dung bị chèn ký tự lạ để giấu yêu cầu mã OTP."),
    ("matkhau", 25, "Nội dung bị chèn ký tự lạ để giấu yêu cầu mật khẩu."),
    ("dautu", 10, "Nhắc tới đầu tư trong tin nhắn bị làm rối chữ."),
    ("loinhuan", 15, "Nhắc tới lợi nhuận trong tin nhắn bị làm rối chữ."),
    ("khoataikhoan", 20, "Nội dung bị chèn ký tự lạ để giấu đe dọa khóa tài khoản."),
    ("xacminh", 10, "Nhắc tới xác minh trong tin nhắn bị làm rối chữ."),
    ("khuyenmai", 15, "Nội dung bị chèn ký tự lạ để giấu chuyện khuyến mãi."),
    ("dacbiet", 10, "Nhắc tới ưu đãi đặc biệt trong tin nhắn bị làm rối chữ."),
    ("cado", 20, "Nội dung bị chèn ký tự lạ để giấu chuyện cá độ."),
    ("tangqua", 15, "Nội dung bị chèn ký tự lạ để giấu chuyện tặng quà."),
    ("mienphi", 10, "Nhắc tới miễn phí trong tin nhắn bị làm rối chữ."),
]


OFFICIAL_RE = re.compile(
    r"(?:[a-z0-9-]+\.)*(?:vietcombank\.com\.vn|bidv\.com\.vn|"
    r"vietinbank\.vn|agribank\.com\.vn|techcombank\.com\.vn|"
    r"mbbank\.com\.vn|acb\.com\.vn|vpbank\.com\.vn|tpb\.vn|"
    r"sacombank\.com\.vn|hdbank\.com\.vn|vib\.com\.vn|"
    r"gov\.vn|momo\.vn|zalopay\.vn|shopee\.vn|lazada\.vn|tiki\.vn)\b",
    re.IGNORECASE)

DOMAIN_RE = re.compile(
    r"(?:https?://)?(?:[a-z0-9-]{2,}\.)+(?:com|vn|net|org|info|xyz|top|click|"
    r"online|site|vip|live|buzz|bid|win|loan|work|fun|icu|monster|quest|"
    r"sbs|cfd|bond|cc|me|io|app|link|shop|store|today|world|life)\b",
    re.IGNORECASE)


_HOMOGLYPHS = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d", "ɡ": "g", "ɩ": "i",
})
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s",
                       "7": "t", "@": "a", "$": "s"})


FUZZY_SQUASH = [
    (r"khuyen.{0,8}mai", 15, "Giấu chuyện khuyến mãi bằng ký tự chèn giữa chữ."),
    (r"dac.{0,8}biet", 10, "Giấu ưu đãi đặc biệt bằng ký tự chèn giữa chữ."),
    (r"ca.{0,4}do", 15, "Giấu chuyện cá độ bằng ký tự chèn giữa chữ."),
    (r"nop.{0,8}tien", 25, "Giấu yêu cầu nộp tiền bằng ký tự chèn giữa chữ."),
    (r"chuyen.{0,8}tien", 25, "Giấu yêu cầu chuyển tiền bằng ký tự chèn giữa chữ."),
    (r"trung.{0,8}thuong", 20, "Giấu chuyện trúng thưởng bằng ký tự chèn giữa chữ."),
]


def _squash(text):
    text = str(text).lower().translate(_HOMOGLYPHS)
    text = unicodedata.normalize("NFD", text)
    text = "".join(c for c in text if unicodedata.category(c) != "Mn")
    text = text.replace("đ", "d").translate(_LEET)
    return re.sub(r"[^a-z0-9]", "", text)


BRANDS = ["vietcombank", "bidv", "vietinbank", "agribank", "techcombank",
          "mbbank", "acb", "vpbank", "sacombank", "hdbank", "vib", "tpbank",
          "momo", "zalopay", "shopee", "lazada", "tiki", "dichvucong",
          "baohiemxahoi", "viettel", "vinaphone", "mobifone"]
OFFICIAL_DOMAINS = ["vietcombank.com.vn", "bidv.com.vn", "vietinbank.vn",
                    "agribank.com.vn", "techcombank.com.vn", "mbbank.com.vn",
                    "acb.com.vn", "vpbank.com.vn", "tpb.vn",
                    "sacombank.com.vn", "hdbank.com.vn", "vib.com.vn",
                    "dichvucong.gov.vn", "baohiemxahoi.gov.vn", "mps.gov.vn", "moj.gov.vn", "moh.gov.vn", "moet.gov.vn", "gdt.gov.vn", "customs.gov.vn", "momo.vn", "zalopay.vn", "shopee.vn",
                    "lazada.vn", "tiki.vn"]


def _is_official_domain(domain):
    d = domain.lower().strip(".")
    return any(d == o or d.endswith("." + o) for o in OFFICIAL_DOMAINS)


def _edit_distance(a, b):
    if abs(len(a) - len(b)) > 2:
        return 99
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[-1] + 1,
                           prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _lookalike_signals(text):
    found, score = [], 0
    raw = str(text)
    if re.search(r"https?://[^/\s]*@", raw, re.IGNORECASE):
        found.append({"signal": "at_sign_link_trick",
                      "explanation": "Link dùng dấu @ để giấu tên miền thật phía sau, "
                                     "phần phía trước chỉ là mồi giống trang chính thống."})
        score += 40
    domains = DOMAIN_RE.findall(raw)
    for domain in domains:
        d = domain.lower()
        if _is_official_domain(d):
            continue
        squashed = re.sub(r"[^a-z0-9]", "", d)
        hit = None
        for brand in BRANDS:
            if brand in squashed:
                hit = brand
                break
            for label in re.split(r"[^a-z0-9]+", d):
                if len(label) >= 4 and _edit_distance(label, brand) <= 2:
                    hit = brand
                    break
            if hit:
                break
        if hit:
            found.append({"signal": "lookalike_official_domain",
                          "explanation": "Tên miền gần giống thương hiệu/trang chính thống "
                                         "nhưng không phải tên miền chính thức. "
                                         "Đây là kiểu giả mạo rất phổ biến."})
            score += 40
            break
    return found, score


def _obfuscation_signals(text):
    found = []
    score = 0
    squashed = _squash(text)
    for keyword, weight, explanation in SQUASH_KEYWORDS:
        if keyword in squashed:
            found.append({"signal": "obfuscated_" + keyword,
                          "explanation": explanation})
            score += weight
    for pattern, weight, explanation in FUZZY_SQUASH:
        if re.search(pattern, squashed):
            found.append({"signal": "fuzzy_hidden_keyword", "explanation": explanation})
            score += weight
    defanged = re.sub(r"hxxps?", "https", str(text), flags=re.IGNORECASE)
    defanged = defanged.replace("[.]", ".").replace("(.)", ".")
    defanged = re.sub(r"\s+dot\s+", ".", defanged, flags=re.IGNORECASE)
    strange = DOMAIN_RE.search(defanged)
    if strange and not _is_official_domain(strange.group(0)):
        found.append({"signal": "strange_domain",
                      "explanation": "Có đường link/tên miền lạ trong tin nhắn. "
                                     "Đừng bấm vào khi chưa rõ nguồn."})
        score += 25
    raw = str(text)
    if any(ord(c) in (0x200b,0x200c,0x200d,0x2060,0xfeff) or 0xE0000 <= ord(c) <= 0xE007F for c in raw):
        found.append({"signal": "invisible_unicode",
                      "explanation": "Tin nhắn chứa ký tự vô hình chèn giữa chữ, dấu hiệu cố tình lách bộ lọc."})
        score += 25
    symbols = sum(1 for c in raw if not c.isalnum() and not c.isspace())
    if len(raw) >= 30 and symbols / max(len(raw), 1) > 0.18:
        found.append({"signal": "heavy_obfuscation",
                      "explanation": "Tin nhắn chèn rất nhiều ký tự lạ giữa các chữ, "
                                     "dấu hiệu cố tình lách bộ lọc lừa đảo."})
        score += 20
    extra, extra_score = _lookalike_signals(text)
    found.extend(extra)
    score += extra_score
    scen, scen_score = _scenario_signals(text)
    found.extend(scen)
    score += scen_score
    known, known_score = _known_bad_signals(text)
    found.extend(known)
    score += known_score
    return found, score

# Red-team scenario patterns (defensive): impersonation + money request,
# emergency transfer, deposit-before-receipt, too-good returns, fake
# verification/login pages. Written from the defender side to catch the
# shape of common scams, not any single wording.
SCENARIOS = [
    (r"(hoc phi|giu cho|trung tuyen).*(chuyen|dong|nop|tai khoan)",
     35, "Đóng học phí/giữ chỗ qua tài khoản được gửi trong tin nhắn, cần kiểm chứng với nhà trường qua kênh chính thức."),
    (r"(cap cuu|tai nan|mo gap|benh vien).*(chuyen|gui).*(trieu|tien|tai khoan)",
     40, "Chuyện cấp cứu giục chuyển tiền gấp là chiêu giả người thân/bệnh viện rất phổ biến, gọi trực tiếp kiểm chứng trước."),
    (r"(nhiem vu|like video|hoa hong).*(nap|dong|truoc)",
     40, "Làm nhiệm vụ nhận hoa hồng nhưng phải nạp tiền trước là dấu hiệu lừa đảo việc làm online."),
    (r"(bitcoin|crypto|usdt|bot giao dich).*(nap|loi|lai|rut)",
     35, "Nạp tiền điện tử cho bot/nhóm tín hiệu hứa lãi là rủi ro lừa đảo đầu tư."),
    (r"(ung ho|tu thien|lu lut).*(tai khoan ca nhan|chuyen khoan)",
     30, "Kêu gọi từ thiện chuyển vào tài khoản cá nhân cần kiểm chứng tổ chức đứng ra."),
    (r"(doi tai khoan|tai khoan moi|tai khoan nhan tien)",
     35, "Thông báo đổi tài khoản nhận tiền là chiêu chiếm đoạt thanh toán, xác nhận lại qua kênh quen thuộc."),
    (r"(dat coc|giu phong|giu ve|giu gia|giu suat)",
     30, "Giục đặt cọc giữ chỗ/giữ vé/giữ giá trước khi gặp mặt, xem hàng thật là rủi ro mất cọc."),
    (r"(dat nen|so do).*(dat coc|sinh loi|gap doi)",
     40, "Đất giá rẻ giục đặt cọc kèm cam kết sinh lời là dấu hiệu lừa đảo bất động sản."),
    (r"(vi pham ban quyen|bi xoa trang|xoa tai khoan).*(xac minh|link|24 gio)",
     40, "Đe dọa xóa trang/tài khoản rồi dẫn tới link xác minh là chiêu chiếm tài khoản."),
    (r"(tich xanh|meta).*(dang nhap|link|mien phi)",
     40, "Cấp tích xanh miễn phí qua link đăng nhập là chiêu đánh cắp tài khoản mạng xã hội."),
    (r"(qua sinh nhat|nhan qua|tang).*(thong tin the|nhap.*the|link)",
     35, "Nhận quà mà phải nhập thông tin thẻ qua link là dấu hiệu đánh cắp thông tin thẻ."),
    (r"(san giao dich|nap tien).*(tang.*von|dong thue.*rut|rut tien.*thue)",
     40, "Sàn tặng vốn rồi bắt đóng thuế/phí mới cho rút tiền là chiêu sàn giả."),
    (r"(doi tien|tien le).*(chuyen khoan truoc|giu tien)",
     35, "Đổi tiền mà phải chuyển khoản trước để giữ tiền là rủi ro lừa đảo."),
    (r"(lam giau|kiem \d+ trieu).*(dong|hoc phi|khoa hoc)",
     30, "Khóa học hứa thu nhập lớn bất thường cần kiểm chứng kỹ trước khi đóng tiền."),
    (r"(vang.*re hon|gia re hon thi truong).*(chuyen khoan|dat coc)",
     40, "Vàng/hàng giá rẻ hơn thị trường nhiều và giục chuyển khoản đặt cọc là dấu hiệu lừa đảo."),
    (r"(can bo dieu tra|cong an|vien kiem sat|toa an).*(chuyen tien|tai khoan tam giu|khong duoc noi)",
     45, "Giả danh cơ quan điều tra giục chuyển tiền và giữ bí mật là chiêu lừa đảo kinh điển, cơ quan thật không làm việc kiểu này."),
    (r"(cuc thue|no thue|phat nguoi).*(nop.*link|phong toa|tranh tang)",
     35, "Thông báo thuế/phạt giục nộp qua link lạ cần kiểm chứng trên cổng dịch vụ công chính thức."),
    (r"(hai quan|thong quan).*(dong phi|nop phi|chuyen)",
     35, "Đóng phí hải quan/thông quan qua tin nhắn để nhận kiện hàng là chiêu lừa đảo phổ biến."),
    (r"(quan nhan|si quan).*(gui qua|dong phi|hai quan)",
     35, "Người yêu qua mạng gửi quà rồi nhờ đóng phí hải quan là chiêu lừa tình lấy tiền."),
    (r"(trung.*iphone|trung thuong|nhan giai).*(dong phi|phi van chuyen)",
     35, "Trúng thưởng mà phải đóng phí trước để nhận giải là dấu hiệu lừa đảo."),
    (r"(cai.*apk|tai ung dung.*link|cai file)",
     35, "Cài ứng dụng từ link/file lạ ngoài kho ứng dụng chính thức có thể chứa mã độc đánh cắp tài khoản."),
    (r"(anydesk|teamviewer|dieu khien tu xa|chia se man hinh)",
     40, "Yêu cầu cài phần mềm điều khiển từ xa để hỗ trợ ngân hàng là dấu hiệu chiếm quyền điện thoại/máy tính."),
    (r"(giam doc|sep).*(chuyen gap|hoan lai|dang hop)",
     35, "Giả danh sếp giục chuyển tiền gấp là chiêu lừa đảo trong doanh nghiệp, gọi xác nhận trực tiếp."),
    (r"(ca do|nha cai|tai xiu|xo so|lo de|casino|slot|ban ca|keo bong)",
     35, "Cờ bạc mạng: cá độ, nhà cái, tài xỉu, xổ số, casino là hoạt động bị cấm và thường kèm lừa đảo nạp tiền không rút được."),
    (r"(khuyen mai|hoan tra|tang).*(nap dau|nap tien|nap.*rut)",
     35, "Khuyến mãi nạp đầu, hoàn trả khi nạp là mồi của trang cờ bạc/lừa đảo, nạp vào thường không rút ra được."),
    (r"(bat coc|cach ly|o yen trong phong|tat lien lac).*(gia dinh|chuoc|dieu tra)",
     45, "Bắt cóc online: ép cách ly, cấm liên lạc rồi đòi tiền chuộc. Gọi ngay người thân qua số đã lưu và báo công an."),
    (r"(vneid|so do|tro cap|bao hiem xa hoi).*(cai app|tich hop|otp|quet khuon mat|link)",
     40, "Giả cán bộ tích hợp VNeID/sổ đỏ/trợ cấp qua app lạ, OTP, quét khuôn mặt là dấu hiệu lừa đảo."),
    (r"(diem thuong|doi qua|doi iphone).*(dang nhap|link|het han)",
     35, "SMS đổi điểm thưởng chứa link đăng nhập là chiêu giả ngân hàng, ngân hàng không gửi link kiểu này."),
    (r"(sinh trac hoc).*(link|cap nhat.*link|khoa tai khoan)",
     40, "Cập nhật sinh trắc học chỉ làm trong ứng dụng ngân hàng chính thức, không qua link trong tin nhắn."),
    (r"(binh chon|khao sat).*(dang nhap|otp|mat khau|link)",
     40, "Link bình chọn/khảo sát bắt đăng nhập lại là chiêu chiếm tài khoản."),
    (r"(lay lai tai khoan|khoi phuc tai khoan).*(phi|ma xac thuc|mat khau|gift card)",
     40, "Hỗ trợ lấy lại tài khoản thu phí và xin mã là lừa đảo, khôi phục thật làm miễn phí trong ứng dụng."),
    (r"(gui.*nhan.*gap doi|nhan lai gap doi|airdrop|claim).*(btc|usdt|crypto|vi|seed)",
     45, "Gửi tiền điện tử nhận gấp đôi, claim airdrop, xin cụm từ khôi phục ví là lừa đảo."),
    (r"(seed phrase|cum tu khoi phuc|connect vi|ky xac nhan.*vi|approve.*vi)",
     45, "Không bao giờ gửi cụm từ khôi phục ví hay ký xác nhận ví lạ, mất toàn bộ tiền trong ví."),
    (r"(cho thue tai khoan|muon tai khoan|ban tai khoan|cho thue sim|nhan tien ho|chuyen tiep.*giu.*%)",
     45, "Cho thuê tài khoản, SIM, nhận chuyển tiền hộ là tiếp tay rửa tiền, có thể bị truy cứu."),
    (r"(gui anh|anh nhay cam|video.*nhay cam).*(chuyen tien|gui cho ban be|gui cho gia dinh)",
     45, "Tống tiền bằng ảnh nhạy cảm thật hoặc ghép AI. Không chuyển tiền, lưu chứng cứ và báo công an."),
    (r"(shipper|giao hang|goi hoi vien|dang ky nham).*(huy|otp|internet banking|link|tru.*trieu)",
     40, "Giả shipper rồi báo đăng ký nhầm gói hội viên, dẫn link hủy để lấy OTP là chiêu lừa đảo mới."),
    (r"(chuyen nham|hoan.*tai khoan nay|tien.*vao tai khoan).*(gap|de doa|cho vay)",
     35, "Chuyển nhầm tiền rồi ép hoàn vào tài khoản khác hoặc biến thành khoản vay nặng lãi, liên hệ ngân hàng xử lý."),
    (r"(lay lai tien da mat|thu hoi tien|da thu hoi).*(phi xu ly|phi.*giai ngan|nop phi)",
     40, "Giả cơ quan thu hồi tiền đã mất, bắt nộp phí trước là lừa đảo lần hai."),
    (r"(tro nang|accessibility).*(bat|cap quyen|cai app|mo khoa)",
     45, "Bật quyền Trợ năng cho ứng dụng lạ giúp kẻ lừa đảo tự thao tác điện thoại và lấy tiền."),
    (r"(nang cap esim|doi sim|cap nhat sim).*(ma xac thuc|otp|khoa so)",
     40, "Giả nhà mạng nâng cấp eSIM xin mã xác thực là chiêu chiếm số điện thoại."),
    (r"(bao do visa|bao dau|combo.*giam 50|ve.*gia re).*(coc|phi|ho chieu)",
     35, "Visa bao đậu, combo du lịch rẻ bất thường bắt đặt cọc vào tài khoản cá nhân là rủi ro lừa đảo."),
    (r"(giftcode|kim cuong|quan huy|tai khoan vip).*(dang nhap|otp|phi|mien phi)",
     35, "Tặng giftcode, vật phẩm game miễn phí bắt đăng nhập web lạ là chiêu chiếm tài khoản game."),
    (r"(vay online|duyet.*5 phut).*(phi ho so|dong phi truoc)",
     35, "Vay duyệt siêu nhanh nhưng bắt đóng phí hồ sơ trước là dấu hiệu lừa đảo cho vay."),
]


def _plain(text):
    text = unicodedata.normalize("NFD", str(text).lower())
    text = "".join(c for c in text if unicodedata.category(c) != "Mn")
    return text.replace("đ", "d")


def _scenario_signals(text):
    plain = _plain(text)
    found, score = [], 0
    for pattern, weight, explanation in SCENARIOS:
        if re.search(pattern, plain):
            found.append({"signal": "scam_scenario", "explanation": explanation})
            score += weight
    return found, score


import json as _json
import os as _os

def _load_known_bad():
    path = _os.path.join(_os.path.dirname(__file__), "known_bad.json")
    try:
        with open(path, encoding="utf-8") as f:
            return _json.load(f)
    except Exception:
        return []


KNOWN_BAD = _load_known_bad()


def _known_bad_signals(text, entries=None):
    entries = KNOWN_BAD if entries is None else entries
    plain = _plain(text)
    digits = re.sub(r"\D", "", str(text))
    found = []
    for entry in entries:
        value = str(entry.get("value", "")).strip().lower()
        if not value:
            continue
        value_digits = re.sub(r"\D", "", value)
        hit = value in plain or (len(value_digits) >= 8 and value_digits in digits)
        if hit:
            found.append({"signal": "known_scammer",
                          "explanation": "Trùng danh sách lừa đảo đã biết: " + value +
                                         ". " + str(entry.get("note", ""))})
    return found, 100 if found else 0


ADVICE = [
    "Không bấm vào đường link trong tin nhắn.",
    "Không cung cấp mã OTP, mật khẩu cho bất kỳ ai.",
    "Tự gọi tổng đài chính thức ghi trên thẻ hoặc trong ứng dụng ngân hàng.",
    "Hỏi người thân trước khi chuyển tiền.",
    "Nếu đã chuyển tiền, báo ngân hàng ngay để xin phong tỏa.",
]


VN_MOBILE_PREFIXES = {"032","033","034","035","036","037","038","039","052",
                      "055","056","058","059","070","076","077","078","079",
                      "081","082","083","084","085","086","088","089","090",
                      "091","092","093","094","096","097","098","099"}


def check_phone_or_account(value):
    """Check a phone number or bank account number for odd signs.

    Local pattern check only: no database lookup, cannot prove who owns
    the number. Returns level, score, signals and advice.
    """
    raw = str(value).strip()
    digits = re.sub(r"\D", "", raw)
    found, score = [], 0
    def add(signal, weight, explanation):
        nonlocal score
        found.append({"signal": signal, "explanation": explanation})
        score += weight
    if raw.startswith("+") and not digits.startswith("84"):
        add("foreign_number", 25,
            "Số nước ngoài. Cơ quan, ngân hàng Việt Nam không gọi từ số nước ngoài để yêu cầu chuyển tiền.")
    if digits.startswith("1900") or digits.startswith("1800"):
        add("premium_number", 20,
            "Đầu số tổng đài tính phí. Kiểm tra đúng số tổng đài chính thức trước khi gọi lại.")
    if len(digits) == 10 and digits.startswith("0"):
        if digits[:3] not in VN_MOBILE_PREFIXES:
            add("unknown_prefix", 25,
                "Đầu số di động không thuộc các nhà mạng quen thuộc ở Việt Nam.")
    elif len(digits) in (11, 12) and digits.startswith("84"):
        if "0" + digits[2:4] not in VN_MOBILE_PREFIXES:
            add("unknown_prefix", 20, "Đầu số sau mã +84 trông lạ.")
    if len(set(digits)) <= 2 and len(digits) >= 8:
        add("repeated_digits", 20,
            "Số lặp lại bất thường, hay gặp ở số giả hoặc số rác.")
    if digits in ("0123456789", "0987654321", "1234567890"):
        add("sequential_digits", 25, "Dãy số liên tục, gần như chắc chắn không phải số thật của cơ quan hay ngân hàng.")
    phone_shaped = (len(digits) == 10 and digits.startswith("0")) or (len(digits) == 11 and digits.startswith("84"))
    if 8 <= len(digits) <= 19 and not phone_shaped:
        add("account_like", 10,
            "Trông giống số tài khoản. Công cụ không tra được chủ tài khoản, hãy đối chiếu tên người nhận hiện trong ứng dụng ngân hàng trước khi chuyển.")
    if len(digits) < 8:
        add("too_short", 15, "Số quá ngắn, không giống số điện thoại hay tài khoản đầy đủ.")
    score = min(score, 100)
    level = "high" if score >= 40 else "suspicious" if score >= 10 else "low"
    return {"level": level, "score": score, "signals": found, "advice": ADVICE}


def _normalize(text):
    text = unicodedata.normalize("NFC", str(text)).lower()
    return re.sub(r"\s+", " ", text)


def check_message(text):
    """Check one message. Returns level, score, signals and advice."""
    normalized = _normalize(text)
    found = []
    score = 0
    for name, weight, explanation, patterns in SIGNALS:
        if any(re.search(pattern, normalized) for pattern in patterns):
            found.append({"signal": name, "explanation": explanation})
            score += weight
    domains = DOMAIN_RE.findall(str(text))
    if domains and all(_is_official_domain(d) for d in domains):
        kept = [i for i in found if i["signal"] != "suspicious_link"]
        if len(kept) != len(found):
            score = max(0, score - 20)
            found = kept
    extra_found, extra_score = _obfuscation_signals(text)
    seen = {item["signal"] for item in found}
    for item in extra_found:
        if item["signal"] not in seen:
            found.append(item)
            score += extra_score if item is extra_found[0] else 0
    score = min(score, 100)
    names = {item["signal"] for item in found}
    if score >= 55 or any(combo <= names for combo in DANGEROUS_COMBOS):
        level = "high"
    elif score >= 20:
        level = "suspicious"
    else:
        level = "low"
    return {
        "level": level,
        "score": score,
        "signals": found,
        "advice": list(ADVICE),
    }
