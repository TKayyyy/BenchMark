# Báo cáo tiến độ nghiên cứu AdverPack V2

Cập nhật theo metadata release `r002` (18/12/2026).

## Mục tiêu nghiên cứu

AdverPack V2 hướng đến xây dựng benchmark đáng tin cậy cho Malicious Package Detection và nghiên cứu Evidence-Centric Detection. Giai đoạn hiện tại tập trung vào Dataset Quality Audit, Data Quality Remediation và khả năng truy xuất bằng chứng của từng mẫu trước khi thực hiện các đánh giá chính thức.

## Công việc đã hoàn thành

- Kiểm kê và kiểm tra tính toàn vẹn của 10.500 gói gốc (7.000 benign, 3.500 malicious) và 49.000 artifact biến thể thuộc 14 nhóm.
- Điều tra các vấn đề về provenance, original–variant lineage, exact duplicate, data leakage, artifact format bias và phạm vi behavioral evidence.
- Khôi phục 15 manifest lịch sử V1, xác minh SHA-256 của manifest và đối chiếu digest đã ghi nhận của 7.000 artifact core giữa V1 và V2. Bằng chứng digest tại thời điểm các detector chạy V1 vẫn thiếu.
- Xây dựng hai release metadata dẫn xuất `r001` và `r002` để lưu quyết định eligibility, lineage và các kết quả kiểm tra chất lượng dữ liệu có thể tái lập.
- Phát hiện 168 dòng feature chưa xác minh được lineage và đánh dấu cách ly 504 dòng OOF prediction liên quan trong lớp metadata.

## Trạng thái hiện tại

| Hạng mục | Trạng thái | Kết quả |
| --- | --- | --- |
| Dataset Inventory và Data Quality Audit | Hoàn thành điều tra | Đã xác định tám nhóm vấn đề chất lượng dữ liệu (DQ-01 đến DQ-08). |
| DQ-01 — Original–Variant Lineage | `RESOLVED_WITH_SCOPE` | Đã nghiệm thu trong phạm vi `V2_LINEAGE_AND_STATIC_VALIDITY`. Có 48.832 cặp ở trạng thái `CANDIDATE`, 168 artifact lịch sử cách ly và 168 vị trí cặp còn thiếu. |
| DQ-02 — Feature Provenance | `BLOCKED` | 157.332 dòng feature chỉ có artifact đầu vào dự kiến. Thiếu bằng chứng về input SHA-256, extraction run, extractor version và ánh xạ cột đầu vào của model. |
| DQ-03 đến DQ-08 | Chờ remediation | Các vấn đề về split, format bias, behavioral evidence, phạm vi metric, provenance và eligibility đã được ghi nhận. |

Release `r002` đã vượt qua kiểm tra khóa bản ghi, số đếm, SHA-256 của 99 tệp nguồn và tái lập 9 tệp metadata. Kiểm tra nội dung dataset và toàn bộ release `r001` xác nhận tính toàn vẹn của dữ liệu đã lưu.

## Công việc tiếp theo

1. Hoàn thiện hồ sơ Feature Provenance để xác định phạm vi feature và prediction đủ điều kiện sử dụng.
2. Xử lý exact duplicate và thiết kế phân hoạch đánh giá độc lập.
3. Chuẩn hóa behavioral evidence, ground truth và các điều kiện eligibility.
4. Chốt Dataset Taxonomy và giao thức benchmark trước khi thực hiện đánh giá mới.

Nguồn số liệu của báo cáo là [Data Quality Resolution](DATA_QUALITY_RESOLUTION.md) và [verification của release r002](metadata/adverpack-v2/remediation/r002/verification.json). Kết quả hiện tại phản ánh chất lượng dữ liệu và các quyết định remediation đã được kiểm tra. Tập benchmark chính thức vẫn đang trong giai đoạn hoàn thiện điều kiện đánh giá.

Xem thêm [biên bản rà soát repository](REPO_AUDIT.md) để biết các hiệu chỉnh mã nguồn, tài liệu và giới hạn đã được đối chiếu.
