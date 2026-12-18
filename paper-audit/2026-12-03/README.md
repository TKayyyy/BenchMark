# AdverPack · Rà soát Table 5 và mô tả thí nghiệm

Bản rà soát ngày **03/12/2026** dựa trên ba CSV dự đoán đã lưu, manifest cặp, manifest nguồn và các log runtime hiện có. [Workbook Table 5 và độ phủ](table-5-va-do-phu.xlsx) có bốn số đếm gốc cho từng hàng và công thức tính lại. [Danh sách SHA-256](sources.sha256) ghi phiên bản chính xác của các CSV dùng để rà soát.

## 1. Table 5 tính lại từ dự đoán theo cặp

Bảng dưới dùng **6.832 cặp đã qua kiểm tra tĩnh** từ 488 gói độc hại gốc. Mỗi cặp có hai dự đoán và trùng khóa `(package_id, original_path, adversarial_path)` giữa manifest và CSV. Cả ba baseline được đối chiếu trên cùng tập cặp. Workbook còn lưu kết quả chấm thô của 7.000 cặp và phép phân tích trên 1.939 cặp combo có log runtime đạt. Hai tập sau có phạm vi kiểm tra khác nhau.

| Detector | Cả hai `n11` | Chỉ gốc `n10` | Chỉ biến đổi `n01` | Bỏ sót cả hai `n00` | Recall gốc | Recall biến đổi | ASR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| EMPHunter | 6.145 | 603 | 7 | 77 | 98,77% | 90,05% | 8,94% |
| KillingTwoBirds | 3.396 | 160 | 43 | 3.233 | 52,05% | 50,34% | 4,50% |
| RAG + luật | 6.496 | 0 | 100 | 236 | 95,08% | 96,55% | 0,00% |

Với `N = n11 + n10 + n01 + n00`, recall gốc bằng `(n11 + n10) / N`, recall biến đổi bằng `(n11 + n01) / N`, còn ASR bằng `n10 / (n11 + n10)`. ASR bỏ trống khi mẫu số bằng 0. Đơn vị phân tích là **cặp**. Nếu tính khoảng tin cậy, lấy mẫu lại theo gói gốc và giữ các biến thể của cùng gói trong một cụm. Tính precision, F1 hoặc false-positive rate cho bài báo trên một lần đánh giá có đủ mẫu benign và malicious. Ba CSV theo cặp hiện có chỉ chứa cặp malicious.

**MalGuard đang thiếu CSV gốc.** Ba giá trị 93,40%, 56,60% và 15,53% đến từ nhận xét của reviewer. Nếu hai recall và ASR dùng cùng tập cặp, quan hệ `Recall_gốc − Recall_biến_đổi = (n10 − n01) / N` và `n01 ≥ 0` buộc ASR ít nhất `(0,9340 − 0,5660) / 0,9340 ≈ 39,40%`. Vì vậy bộ ba giá trị trong phản biện cần được đối chiếu lại theo cặp. Muốn điền hàng MalGuard cần CSV có dự đoán hai phía, khóa cặp, trạng thái và quy tắc ra nhãn của lần chạy đó.

Đoạn tiếng Anh cho chú thích Table 5

> We computed paired recall and attack success rate from the same set of malicious package pairs. We report the four joint detection outcomes: both detected, original only, variant only, and neither detected. The primary table uses 6,832 pairs that passed static validation. A supplementary check uses the subset with successful runtime observations, which covers the four compound groups.

## 2. Số cặp và bằng chứng kiểm tra

| Nhóm | Có trong CSV đã chấm | Kiểm tra tĩnh đạt | STATIC_FAIL | Có log runtime | Runtime đạt | Runtime fail | Thiếu log runtime |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Bốn nhóm combo | 2.000 | 1.952 | 48 | 1.952 | 1.939 | 13 | 48 |
| Mười nhóm biến đổi đơn | 5.000 | 4.880 | 120 | 0 | 0 | 0 | 5.000 |
| **Tổng** | **7.000** | **6.832** | **168** | **1.952** | **1.939** | **13** | **5.048** |

- **Tập gốc và số cặp được tạo.** Manifest gốc có 500 gói malicious và 1.000 gói benign. Mười bốn manifest tạo mẫu có tổng 7.000 bản ghi và đều đối chiếu được với manifest chấm điểm. Ba CSV dự đoán đều có đúng 7.000 khóa cặp duy nhất với `status=ok`. Giá trị này là trạng thái dự đoán của runner. [Manifest gói gốc](../../datasets/datasetAdvPack/original/package_dataset/package_manifest.csv) · [Manifest chấm điểm](../../datasets/manifest_advpack_pairs.csv)
- **Đối chiếu artifact.** SHA-256 của 500 archive gốc và 7.000 archive biến thể khớp các trường hash tương ứng trong manifest nguồn. Cả 168 cặp `STATIC_FAIL` vẫn có trong CSV đã chấm. Mọi archive biến thể có hash khác bản gốc. Hash chỉ xác định đúng artifact và sự khác biệt ở mức byte.
- **Độ phủ runtime.** Bốn log có 1.952 bản ghi và 1.939 bản ghi đạt (**99,33% trên số đã thử**). Có 13 bản ghi fail. Log liên kết bằng nhóm combo và tên gói, còn hash của từng archive được kiểm tra riêng qua manifest nguồn. Với 5.048 cặp thiếu log, trạng thái runtime là **chưa xác định**. Tỷ lệ 99,33% áp dụng cho snapshot này, còn khoảng 97,2–99,2% mà phản biện trích cần đối chiếu với snapshot của bài đã nộp. [Báo cáo runtime](../../../Dataset/AdvPack-20260818T025609Z-1-001/AdvPack/README.md#44-sandbox-verify-hành-vi-runtime-bảo-toàn)

Đoạn tiếng Anh cho phần kiểm tra hành vi

> Runtime agreement refers to the observations available under the test conditions and observation window. For example, in an inert fixture, a marker can be a request to a local test collector carrying a fixed event ID. We record whether the same event ID is observed for both members of the pair. The archived run logged runtime checks for 1,952 pairs across four compound groups and marked 1,939 as passing. Pairs without runtime evidence were recorded as unverified. Our conclusions about behavioral agreement are limited to the recorded observations and test conditions.

## 3. Mô tả baseline RAG và phạm vi kết luận

Bản runner đang dùng phân tích tĩnh archive, truy xuất một mẫu tương tự từ kho tham chiếu rồi chuyển kết quả truy xuất vào bộ luật chấm điểm. Điểm tương đồng có thể làm thay đổi điểm rủi ro. Phần giải thích được tạo từ thông tin mà bộ luật đã xử lý. Adapter gộp `SUSPICIOUS` và `MALICIOUS` thành nhãn dương. Ngưỡng tương ứng là **30/100**, tức **0,30** trên thang điểm trong CSV. Kiểm tra **14.000 dự đoán đã lưu** gồm 7.000 bản gốc và 7.000 bản biến thể cho kết quả **0 trường hợp** lệch giữa nhãn lưu và quy tắc `score ≥ 0.30`. [Phân tích archive và retrieval](../../../RAG/detector/engine.py#L74) · [Bộ tính điểm và ngưỡng](../../../RAG/llm/analyzer.py#L69) · [Cách adapter gộp nhãn](../../baselines/model_adapters.py#L45)

Đoạn tiếng Anh thay cho mô tả detector trong Section 4.1

> The retrieval-assisted rules baseline extracts static behavior features from the package archive and retrieves the most similar reference pattern. Deterministic rules combine static evidence and retrieval similarity into a risk score. We count both Suspicious and Malicious verdicts as detections, corresponding to a normalized score of at least 0.30.

Đoạn tiếng Anh thay cho kết luận rộng về độ bền của LLM

> Our results characterize the evaluated detectors under the specified dataset and scoring protocol. The retrieval-assisted baseline tests how a deterministic scoring system with retrieval behaves under this protocol. The robustness of generative LLM classification remains an open question for this experiment.

## Khi nhập dataset tiếp theo

1. Lưu snapshot của manifest gói gốc, manifest cặp và log dự đoán. Giữ ID gói gốc ổn định và lưu SHA-256 cho hai artifact của từng cặp. Kiểm tra trùng theo tên gói chuẩn hóa và hash giữa train, validation và test.
2. Ghi trạng thái kiểm tra tĩnh và runtime thành các trường riêng. Gắn log runtime với hash của từng archive. Giữ trạng thái thiếu bằng chứng riêng với fail. Chốt quy tắc đưa mẫu vào bảng trước khi tổng hợp.
3. Cố định phiên bản detector, cấu hình và ngưỡng. Lưu từng dự đoán và các lỗi phân tích cạnh dự đoán. Nếu thêm baseline LLM sinh nhãn, lưu model ID, revision, prompt và nhãn được phân tích từ đầu ra.
4. Đối chiếu khóa cặp rồi đếm lại bốn ô trước khi tính recall hoặc ASR. Nếu cần kiểm tra đúng snapshot hiện tại từ thư mục `Malware`, chạy `sha256sum -c BenchMark-Runner/paper-audit/2026-12-03/sources.sha256`.
