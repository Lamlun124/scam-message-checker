"""Demo: three messages, three levels."""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from scam_checker import check_message  # noqa: E402

MESSAGES = [
    "Ngân hàng thông báo tài khoản bị khóa, cung cấp mã OTP để mở khóa ngay",
    "Chúc mừng bạn trúng thưởng, tặng quà miễn phí, bấm bit.ly/abc để nhận",
    "Nhắc bạn lịch hẹn khám sức khỏe sáng mai lúc 8 giờ.",
]

for message in MESSAGES:
    result = check_message(message)
    print(result["level"], result["score"], "-", message)
    for signal in result["signals"]:
        print("  *", signal["explanation"])
