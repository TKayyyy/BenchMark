# Thay đổi r002 so với r001

- **DQ-01** được nghiệm thu với `RESOLVED_WITH_SCOPE` và `resolution_scope=V2_LINEAGE_AND_STATIC_VALIDITY`. 48.832 `CANDIDATE`, 168 `ORPHAN_VARIANT` và 168 `MISSING_VARIANT` giữ nguyên trạng thái eligibility.
- Thêm `historical_provenance.csv` với 15 manifest V1 đã xác minh theo hash paper-audit và 7.000 đối chiếu digest biến thể core theo snapshot. Nâng `provenance_scope` của 168 orphan lên `V1_PINNED_MANIFEST_DIGEST_MATCH`. Chứng cứ lần chấm V1 vẫn ở `V1_PATH_KEY_ONLY`. Digest tại thời điểm chạy vẫn thiếu.
- Thêm `core_snapshot_diff.csv` với 488 danh tính malicious core chung, 12 danh tính chỉ thuộc V1 và 12 danh tính chỉ thuộc V2. Lịch sử thay từng gói và lý do vẫn ở `REPLACEMENT_HISTORY_UNKNOWN`.
- **DQ-02** giữ `BLOCKED`. Ba bảng feature lineage, feature comparisons và OOF eligibility kế thừa theo byte. Thêm mô tả thiếu ánh xạ 141 cột số CSV sang 140 đầu vào CrossLang, phân biệt model serialization version với extractor version và schema fingerprint. Ghi rõ numeric tolerance thuộc audit.
- Schema `1.1.0` thêm hai bảng bằng chứng, `resolution_scope` trong trạng thái issue, và metadata về nguồn lịch sử đã khóa. `dataset_snapshot_id` kế thừa từ r001.
