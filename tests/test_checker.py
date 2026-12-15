import unittest

from scam_checker import check_message

SCAM_MESSAGES = [
    "Ngân hàng thông báo tài khoản bị khóa, cung cấp mã OTP để mở khóa ngay",
    "Công an thông báo lệnh bắt, chuyển tiền vào tài khoản an toàn trong vòng 2 giờ",
    "EVN thong bao cat dien, dong phi qua link bit.ly/dienluc de xac minh",
    "GHN: don hang bi giu tai hai quan, nop phi hai quan truoc de nhan hang",
    "Chúc mừng trúng thưởng, tặng quà miễn phí, đóng phí nhận thưởng để nhận",
    "Việc nhẹ lương cao, cộng tác viên like kiếm tiền, làm nhiệm vụ nhận tiền mỗi ngày",
    "Đầu tư crypto cam kết lợi nhuận, lãi chắc chắn 30% mỗi tháng",
    "Vay tiền online giải ngân nhanh, vay không cần thế chấp, đóng phí giải ngân",
    "Cài ứng dụng theo file APK, bật trợ năng và chia sẻ màn hình để xác minh",
    "Mẹ ơi con đang cần tiền, chuyển gấp giúp con, đừng gọi lại",
    "VNeID yeu cau cap nhat, cung cap so CCCD va ma OTP tai vneid-update.xyz",
    "Phạt nguội giao thông, nộp phí trước qua link, liên hệ số 0912345678",
]

NORMAL_MESSAGES = [
    "Nhắc bạn lịch hẹn khám sức khỏe sáng mai lúc 8 giờ, mang thẻ bảo hiểm y tế.",
    "Đơn hàng của bạn sẽ giao vào chiều nay, shipper sẽ gọi trước khi đến.",
    "Họp lớp vào chủ nhật tuần này lúc 9 giờ tại quán cà phê cũ nhé.",
    "Hóa đơn điện tháng này đã có trong ứng dụng, bạn kiểm tra khi rảnh.",
    "Chúc mừng sinh nhật, chúc bạn nhiều sức khỏe và niềm vui.",
]


class CheckMessageTest(unittest.TestCase):
    def test_fake_bank_otp_is_high(self):
        result = check_message(SCAM_MESSAGES[0])
        self.assertEqual(result["level"], "high")
        names = [s["signal"] for s in result["signals"]]
        self.assertIn("otp_password", names)

    def test_scam_corpus_never_low(self):
        for message in SCAM_MESSAGES:
            with self.subTest(message=message):
                self.assertIn(check_message(message)["level"],
                              ("suspicious", "high"))

    def test_normal_corpus_stays_low(self):
        for message in NORMAL_MESSAGES:
            with self.subTest(message=message):
                self.assertEqual(check_message(message)["level"], "low")

    def test_dangerous_combo_forces_high(self):
        result = check_message("Cung cấp mã OTP và chuyển tiền ngay")
        self.assertEqual(result["level"], "high")

    def test_international_scams_never_low(self):
        messages = [
            "Your bank account has been locked. Share the verification code to verify immediately",
            "USPS: package held, pay customs fee at bit.ly/usps-fee",
            "IRS tax refund pending, confirm your password to claim",
            "Pay with gift card or wire transfer now, do not tell anyone",
            "Crypto investment, guaranteed profit, double your money risk-free",
            "Microsoft support detected a virus, allow remote access now",
        ]
        for message in messages:
            with self.subTest(message=message):
                self.assertIn(check_message(message)["level"],
                              ("suspicious", "high"))

    def test_normal_english_stays_low(self):
        result = check_message(
            "Reminder: your dentist appointment is tomorrow at 9am.")
        self.assertEqual(result["level"], "low")

    def test_obfuscated_scam_with_strange_domain_is_high(self):
        # Real sample Kuro tested 15/12/2026: punctuation stuffed between
        # letters, hidden "nộp tiền", strange .bid domain. Was green before.
        text = ("Uz Ba'o_Hi'em\"N,hu;Ba:nh,L'o:T'o\"1,00% No,p~Ti:en;?sj;"
                "D,au T,rao;T:g:Ojh{MSdroh.asqd.bid\"upX-88,%-LEM_")
        result = check_message(text)
        self.assertEqual(result["level"], "high")
        names = [s["signal"] for s in result["signals"]]
        self.assertIn("strange_domain", names)
        self.assertIn("heavy_obfuscation", names)

    def test_lookalike_official_domains_are_high(self):
        for domain in ["vietcornbank.com.vn", "vietcombankk.com",
                       "vietcom-bank.com", "dichvucong-gov.vn",
                       "vietcombank.com.vn.evil.xyz", "momo-wallet.xyz"]:
            result = check_message("Đăng nhập tại " + domain)
            self.assertEqual(result["level"], "high", domain)
        self.assertEqual(
            check_message("Thông báo tại vietcombank.com.vn")["level"], "low")
        self.assertEqual(
            check_message("Cổng dichvucong.gov.vn")["level"], "low")

    def test_advice_always_present(self):
        self.assertTrue(check_message("Xin chào")["advice"])


if __name__ == "__main__":
    unittest.main()


REDTEAM_SAMPLES = [
    "Tôi là cán bộ điều tra, anh liên quan vụ án rửa tiền, chuyển tiền vào tài khoản tạm giữ để xác minh, không được nói với ai.",
    "Cục thuế thông báo anh nợ thuế, nộp phạt ngay qua link này kẻo bị phong tỏa tài khoản.",
    "Kiện hàng của anh bị giữ ở hải quan, đóng phí thông quan 2 triệu để nhận hàng.",
    "Nhà trường thông báo đóng học phí kỳ mới qua tài khoản này trước 17h hôm nay.",
    "Con anh đang cấp cứu, chuyển ngay 50 triệu vào tài khoản này để bệnh viện mổ gấp.",
    "Làm nhiệm vụ like video nhận hoa hồng, nạp trước 1 triệu để mở nhiệm vụ cao cấp.",
    "Nhóm tín hiệu Bitcoin, nạp USDT để bot giao dịch tự động, rút lãi mỗi ngày.",
    "Anh là quân nhân Mỹ, muốn gửi quà và tiền về cho em, em đóng phí hải quan giúp anh.",
    "Ủng hộ đồng bào lũ lụt, chuyển khoản vào tài khoản cá nhân này, của ít lòng nhiều.",
    "Chúc mừng bạn trúng iPhone 17, đóng phí vận chuyển 300k để nhận giải.",
    "Tải ứng dụng dịch vụ công tại link này, cài file APK để cập nhật thông tin.",
    "Nhân viên ngân hàng yêu cầu cài AnyDesk để hỗ trợ kiểm tra tài khoản từ xa.",
    "Anh là giám đốc, đang họp, chuyển gấp 100 triệu cho đối tác, lát anh hoàn lại.",
    "Nhà cung cấp đổi tài khoản nhận tiền, thanh toán hóa đơn vào tài khoản mới này.",
    "Phòng đẹp giá rẻ, đặt cọc 3 triệu giữ phòng ngay kẻo người khác thuê mất.",
    "Vay online duyệt trong 5 phút, không cần chứng minh thu nhập, đóng phí hồ sơ trước.",
    "Đất nền sổ đỏ giá rẻ, đặt cọc 50 triệu hôm nay, cam kết sinh lời gấp đôi.",
    "Trang của bạn vi phạm bản quyền, xác minh tại link này trong 24 giờ kẻo bị xóa trang.",
    "Meta cấp tích xanh miễn phí, đăng nhập Facebook tại link này để nhận.",
    "Nhận quà sinh nhật từ ngân hàng, bấm link và nhập thông tin thẻ để nhận 500k.",
    "Sàn giao dịch quốc tế, nạp tiền lần đầu tặng 100% vốn, rút tiền phải đóng thuế trước.",
    "Đổi tiền lẻ mới dịp Tết, chuyển khoản trước để giữ tiền, giao tận nhà.",
    "Khóa học làm giàu, đóng 10 triệu học cách kiếm 100 triệu mỗi tháng.",
    "Xe của anh bị phạt nguội, nộp phạt qua link này để tránh tăng mức phạt.",
    "Mua vàng online giá rẻ hơn thị trường 20%, chuyển khoản đặt cọc để giữ giá.",
]


class RedTeamTest(unittest.TestCase):
    def test_redteam_scenarios_never_low(self):
        for text in REDTEAM_SAMPLES:
            self.assertNotEqual(check_message(text)["level"], "low", text)
