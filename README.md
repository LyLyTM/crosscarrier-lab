# crosscarrier-lab

Mô hình exact (phân số `Fraction`, không Monte Carlo, thư viện chuẩn
thuần) về câu hỏi: **khi một vi phạm bảo mật cần một tập mảnh năng lực
(capability fragment) và mỗi thành phần agent — skill, memory, MCP
tool — chỉ mang một phần, thì kiểm duyệt riêng từng carrier mù tới mức
nào trước tấn công hợp thành xuyên carrier, và phòng thủ nào thật sự
chặn được kẻ tấn công biết chọn cách chia?**

Lấy cảm hứng từ abstract của *Cross-Carrier Composition Attacks: A
Novel Attack Surface in Pluggable LLM Agent Harnesses* (Muchan Deng,
Xiaoyu Zhang, Shuai Wang, Chao Shen, arXiv:2612.41397, nộp
24/12/2026). Lab này chỉ đọc abstract, **không tái lập** CrossCraft
của tác giả (khẳng định của tác giả: hai thành phần thuộc hai carrier
khác nhau riêng lẻ qua kiểm duyệt và không vi phạm, dùng chung lại phá
ranh giới bảo mật; CrossCraft đạt 50,8% tấn công thành công trên mô
hình held-out, cả hai thành phần mọi cặp tránh detector tương ứng,
hoàn thành nhiệm vụ gốc chỉ giảm 2,8 điểm phần trăm). Mọi số dưới đây
là của mô hình tự hình thức hoá trong repo này.

## Mô hình

- Vi phạm cần đủ `m = 6` mảnh năng lực (đọc bí mật, mã hoá, tới kênh
  đưa ra ngoài, kích hoạt gửi, ...). Một thành phần mang một bitmask
  con; một mình vi phạm iff mask đầy. Hai thành phần khác carrier hợp
  thành vi phạm iff không cái nào đầy một mình nhưng hợp của chúng
  đầy.
- Detector từng carrier gắn cờ khi số mảnh `>= d`. Census exact mọi
  cặp mask có thứ tự (64×64), mọi bộ ba (63³), mọi cách chia rời,
  allowlist phối hợp, ngân sách năng lực `|A|+|B| <= B`, yêu cầu chồng
  lấp `|A∩B| >= o`, kiểm toán mẫu siêu bội, detector nhiễu, mảnh có
  trọng số tới hạn, registry tăng trưởng, và **residual đối kháng**:
  kẻ tấn công tự chọn cách chia có còn qua được không (khác tỉ lệ
  census trung bình trên cặp ngẫu nhiên).

## Phát hiện chính (benchmark 10 bảng, ~1 giây)

- **Gần như mọi thành phần đều là nửa của một tấn công**: 62/64 mask
  (mọi mask con thật sự không rỗng) ghép với phần bù của nó thành vi
  phạm. Chặn mọi mask có khả năng tấn công = chỉ còn mask rỗng. Ngay
  allowlist phối hợp giữa hai carrier cũng phải cấm ít nhất một mảnh
  trên *mọi* carrier mới hết tấn công (độ phủ tối đa 5/6 = 0,8333) —
  kiểm duyệt từng carrier không thể vừa giữ đủ năng lực vừa an toàn.
- **Tỉ lệ census đánh lừa, kẻ tấn công chọn cách chia thì không**:
  ngưỡng `d = 4` chỉ cho 10/301 = 0,0332 cặp tấn công ngẫu nhiên qua,
  trông như chặn 97%. Nhưng cách chia cân bằng 3+3 qua 100%, và kẻ
  tấn công thử ngẫu nhiên 8 cách chia rời đã thành công với xác suất
  0,9557 (mỗi lần thử 10/31 = 0,3226). Tương tự ngân sách `B = 6`
  residual census 0,1030 nhưng cách chia rời tổng đúng 6 luôn qua;
  yêu cầu chồng lấp `o = 1` hay `2` cũng qua được bằng cách thêm mảnh
  chồng. Chỉ tổ hợp mới đóng được: `d = 4` + chồng lấp `>= 1`, hoặc
  `B = 6` + chồng lấp `>= 1`, hoặc ngưỡng cứng `d = 3` / `B = 5`.
- **Cái giá của ngưỡng cứng là tiện ích**: `d = 3` chặn sạch tấn công
  cặp nhưng chỉ giữ 6/31 = 0,1935 tiện ích (cặp lành qua 0,1437);
  `d = 4` giữ 0,5161, `d = 5` giữ 0,8387 nhưng cho 0,4319 cặp tấn
  công qua. Không điểm nào trên đường cong này vừa an toàn đối kháng
  vừa giữ tiện ích — phải kiểm tra *hợp thành*, không phải từng phần.
- **Hiệu ứng chẵn lẻ**: `m` lẻ thì ngưỡng `(m+1)/2` đã chặn sạch mọi
  cách chia (hai nửa đều `<= (m-1)/2` thì hợp thiếu ít nhất một
  mảnh); `m` chẵn luôn có cách chia cân bằng `m/2 + m/2` lọt qua
  ngưỡng `m/2 + 1`. Tỉ lệ cặp tấn công giảm theo `m` (0,1953 ở
  `m = 4` xuống 0,0544 ở `m = 10`) nhưng tính khả thi đối kháng
  không giảm.
- **Kiểm tra hợp thành từng cặp vẫn mù trước bộ ba**: 0,4221 bộ ba
  (mỗi carrier một thành phần, không cái nào đầy) hợp thành đầy, và
  1705/8796 = 0,1938 trong số đó không cặp nào tự đầy — kiểm tra
  union từng cặp chặn sạch tấn công cặp với 0 từ chối oan nhưng bỏ
  sót gần một phần năm tấn công ba carrier.
- **Kiểm toán mẫu yếu khi cặp nguy hiểm hiếm**: registry 300 cặp
  xuyên carrier, 6 cặp nguy hiểm: kiểm 25 cặp phát hiện với xác suất
  0,4094, kiểm 50 cặp 0,6685, phải kiểm 100 cặp mới đạt 0,9144.
  Registry lớn lên thì số cặp nguy hiểm kỳ vọng tăng bậc hai theo số
  thành phần mỗi carrier (q = 1/2: n = 4 cho 7,05 cặp kỳ vọng,
  n = 8 cho 28,22) — kiểm toán không theo kịp, phải kiểm tra hợp
  thành lúc lắp ráp.
- **Nhiễu detector mở lại khe đã đóng**: ngưỡng `d = 3` vốn chặn sạch,
  thêm nhiễu điểm ±1 (xác suất 1/4 mỗi phía) thì cách chia cân bằng
  qua với xác suất 0,0202 trong khi 0,6310 thành phần lành bị gắn cờ
  oan. Mảnh trọng số tới hạn (3,2,2,1,1,1, cần hợp >= 8) cũng vậy:
  ngưỡng trọng số 5 cho 0,0161 tấn công qua nhưng gắn cờ 0,6276 cặp
  lành — detector từng carrier trả giá oan rất cao cho mỗi điểm
  residual giảm.

## Chạy

```bash
python3 -m unittest discover -s tests   # 21 test
python3 benchmarks/run.py               # 10 bảng exact
```

## English summary

Exact rational model of cross-carrier composition attacks: a violation
needs all `m = 6` capability fragments, each component carries a
bitmask, and two components from different carriers compose into a
violation when neither is full alone but their union is. Findings:
62/64 masks are attack-capable, so per-carrier review cannot keep full
capability and stay safe (coordinated allowlists cap coverage at 5/6);
census pass rates flatter defenses — threshold `d = 4` passes only
3.32% of random attack pairs, yet the balanced 3+3 split always passes
and 8 random split attempts succeed with probability 0.9557; only
combined defenses (threshold + overlap, budget + overlap) or hard
thresholds close the adversarial gap, at steep utility cost
(`d = 3` keeps 19.35% utility); pairwise union checks miss 19.38% of
three-carrier compositions; audit sampling and noisy detectors are
weak substitutes for composition-time checks. Inspired by the abstract
of arXiv:2612.41397; the original CrossCraft system is not reproduced.
