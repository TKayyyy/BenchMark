# AdverPack V2 · Remediation r001

Lớp metadata dẫn xuất cho DQ-01 và DQ-02. Khóa và hash trong release này thuộc snapshot ghi ở [release.json](release.json). Đánh giá áp dụng theo phạm vi cụ thể trong [DATA_QUALITY_RESOLUTION.md](../../../../DATA_QUALITY_RESOLUTION.md).

## Tệp và số đếm

| Tệp | Nội dung |
| --- | --- |
| `README.md` | Hướng dẫn đọc các bảng và tái lập từ nguồn. |
| [`release.json`](release.json) | Phiên bản schema, snapshot, bảng ánh xạ nguồn, quy tắc dung sai và số đếm. |
| [`sources.sha256`](sources.sha256) | Hash của các nguồn metadata và log, với đường dẫn tính từ gốc repo. |
| [`pair_eligibility.csv`](pair_eligibility.csv) | 49.168 bản ghi quyết định cho các cặp malicious, gồm 49.000 mục có artifact biến thể và 168 vị trí cặp thiếu artifact. |
| [`feature_lineage.csv`](feature_lineage.csv) | 157.500 dòng tương ứng 15 merged feature CSV. |
| [`feature_comparisons.csv`](feature_comparisons.csv) | 1.081 phép đối chiếu trên vector đã lưu. |
| [`oof_eligibility.csv`](oof_eligibility.csv) | 472.500 bản ghi quyết định, bao phủ toàn bộ OOF nguồn. Có 504 dòng cách ly. |
| [`issue_status.csv`](issue_status.csv) | Hai issue trong phạm vi release và điều kiện nghiệm thu còn thiếu. |
| [`verification.json`](verification.json) | Kiểm tra nguồn, khóa, số đếm, tái lập và bảo toàn dataset. |

## DQ-01 · Quyết định cặp

| `record_type` | Số dòng | `eligibility_status` | `reason_code` |
| --- | ---: | --- | --- |
| `MATCHED_PAIR` | 48.832 | `CANDIDATE` | `PAIR_LINEAGE_STATIC_OK` |
| `ORPHAN_VARIANT` | 168 | `QUARANTINED` | `HISTORICAL_STATIC_FAIL_NO_V2_ORIGINAL` |
| `MISSING_VARIANT` | 168 | `QUARANTINED` | `NO_V2_VARIANT_ARTIFACT` |

49.000 tệp biến thể vật lý gồm các mục `MATCHED_PAIR` và `ORPHAN_VARIANT`. Dataset còn có 10.500 tệp gói gốc. Các dòng `MISSING_VARIANT` mô tả vị trí thiếu trong kế hoạch đánh giá của V2. 48.832 cặp ứng viên gồm 6.832 core và 42.000 supplement, đã qua điều kiện lineage theo manifest hiện hành và static `OK`. Các điều kiện về feature, ground truth và thiết kế đánh giá vẫn áp dụng khi chọn mẫu.

Khóa nối gói gốc gồm tên chuẩn hóa, chuỗi phiên bản và SHA-256 gốc, sau đó đối chiếu `label` và `source`. Chuẩn hóa tên chuyển về chữ thường, rồi gộp chuỗi dấu `.`, `_` và `-` thành một dấu `-`. `decision_id` định danh bản ghi trong snapshot. `pair_id` có giá trị trên `MATCHED_PAIR`. `original_manifest_line` và `variant_manifest_line` là số dòng vật lý cuối của bản ghi CSV, tính từ 1 gồm cả header. Đường dẫn artifact tính từ thư mục `dataset/`. Đối chiếu đầy đủ tới tệp nguồn bằng `source_references` và scenario trong `release.json`.

`V2_MANIFEST_PAIR` xác nhận liên kết hai artifact trong phạm vi snapshot hiện hành. `V1_PATH_KEY_ONLY` ghi nhận khớp nhóm, tên–phiên bản gốc và đuôi đường dẫn biến thể trong cả ba log V1 đã khóa hash. Trường `claimed_original_sha256` của mục lịch sử giữ giá trị do manifest biến thể báo cáo. `original_artifact_sha256` để trống khi thiếu artifact gốc tương ứng trong V2. Lịch sử thay danh sách 12 gói và digest của artifact tại thời điểm chấm V1 vẫn chưa xác minh. `V2_ORIGINAL_ONLY` ghi nhận gói gốc hiện hành có vị trí biến thể còn thiếu.

`static_status` lấy từ manifest biến thể và để trống cho vị trí thiếu. `ground_truth_status=PROVISIONAL` giữ nhãn quan sát từ manifest ở cấp bằng chứng hiện có. `behavior_status=UNKNOWN` phản ánh phạm vi release này. Hồ sơ sandbox cần đối chiếu riêng để xác minh trạng thái động.

## DQ-02 · Feature, numeric tolerance và OOF

- `feature_row_id` có dạng `scenario_id:source_csv_line`. Nguồn CSV xác định bằng scenario trong `release.json` và được khóa SHA-256 trong `sources.sha256`.
- `EXPECTED_ONLY` có 157.332 dòng gồm 108.500 artifact gốc dự kiến và 48.832 artifact biến thể dự kiến. `expected_artifact_sha256` lấy từ artifact ứng viên đã nối theo manifest. Toàn bộ `input_artifact_sha256`, `extraction_run_id` và `extractor_version` để trống vì thiếu log đầu vào kiểm chứng được. `row_origin=UNKNOWN` phản ánh tình trạng này.
- `QUARANTINED` có 168 dòng feature với `FEATURE_INPUT_UNRESOLVED`. Khóa `pair_decision_id` trỏ tới vị trí `MISSING_VARIANT` tương ứng. Digest dự kiến và digest đầu vào đều để trống.
- 472.500 dòng OOF đều có `prediction_status=HISTORICAL_OLD_SPLIT` và giữ nguyên số fold ghi trong nguồn. Trong đó có 471.996 dòng `HISTORICAL_ONLY` với `OLD_SPLIT_NOT_REMEDIATED` và 504 dòng `QUARANTINED` với `FEATURE_INPUT_UNRESOLVED` gồm 336 CrossLang và 168 MalGuard. `source_id` cùng `source_csv_line` trỏ về OOF nguồn, còn `feature_row_id` liên kết theo khóa tên–kịch bản. Khóa đó ghi nhận phạm vi ảnh hưởng trên hồ sơ đã lưu. Chuỗi đầu vào thực tế của model cần thêm run log.

Phép so sánh lấy 141 giá trị số hữu hạn dưới dạng `float64`, bỏ cột tên. Hai vector khớp trong dung sai khi từng cột thỏa `math.isclose` với `rel_tol=1e-9` và `abs_tol=1e-12`. `EXACT` ghi hai vector bằng nhau theo giá trị `float64`. `WITHIN_TOLERANCE` ghi trường hợp ít nhất một giá trị khác nhưng tất cả cột đều qua dung sai. `OUTSIDE_TOLERANCE` ghi trường hợp có ít nhất một cột vượt dung sai.

| `comparison_type` | Số dòng | Kết quả |
| --- | ---: | --- |
| `UNRESOLVED_VS_BASELINE` | 168 | 53 exact, 4 trong dung sai, 111 ngoài dung sai |
| `REPLACEMENT_VS_RAW` | 435 | Tất cả trong dung sai |
| `REPLACEMENT_VS_MERGED` | 435 | Tất cả trong dung sai |
| `RAW_VS_MERGED_DIFFERENCE` | 43 | Tất cả trong dung sai |

Phép kiểm tra raw–merged bao phủ 51.000 khóa cùng kịch bản. Bảng chỉ xuất 43 dòng khác giá trị chính xác trong phép kiểm tra này. Numeric proximity mô tả các số đã lưu. Cần extraction log để xác định artifact đầu vào, phiên, thứ tự xuất và nguồn của mỗi vector.

## Nghiệm thu

DQ-01 ở `IN_PROGRESS`. Quyết định cho bản ghi khớp, orphan và vị trí thiếu đã được tạo và kiểm tra. Việc xác minh digest của lần chấm V1, hồ sơ thay danh sách core và nghiệm thu tập ứng viên vẫn còn mở. DQ-02 ở `BLOCKED` đối với nghiệm thu input lineage. Việc cách ly đã thực hiện ở lớp metadata. Điều kiện còn thiếu là bằng chứng xác nhận digest đầu vào, phiên trích xuất và extractor cho từng dòng cần đưa vào đánh giá chính.

## Tái lập

Chạy từ gốc repo với Python 3.12. Trình tạo dưới đây đọc metadata và log đã lưu. Kết quả tái lập nằm ở thư mục tạm. Bảy tệp quyết định và cấu hình được kiểm tra byte-for-byte. `README.md` chứa quy trình, còn `verification.json` ghi kiểm tra nghiệm thu của lần xuất r001.

```bash
set -euo pipefail
r001=metadata/adverpack-v2/remediation/r001
scratch=$(mktemp -d)
sha256sum --check --quiet "$r001/sources.sha256"
sed -n '/^```python$/,/^```$/p' "$r001/README.md" | sed '1d;$d' > "$scratch/builder.py"
python3 -I "$scratch/builder.py" --repo "$PWD" --output "$scratch/replay" --lock "$r001/sources.sha256"
for name in release.json sources.sha256 pair_eligibility.csv feature_lineage.csv feature_comparisons.csv oof_eligibility.csv issue_status.csv; do
    cmp "$r001/$name" "$scratch/replay/$name"
done
```

<details>
<summary>Trình tạo metadata dùng khi tái lập</summary>

```python
"""Derive AdverPack r001 metadata from immutable CSVs and audit records."""

import argparse
from collections import Counter, defaultdict
import csv
import hashlib
import json
import math
from pathlib import Path, PurePosixPath
import re

DATASET = Path('datasets/AdvPack_dataset_3500_7000_uit/dataset')
ARCHIVE_LOCK = Path('paper-audit/2026-12-03/sources.sha256')
HISTORICAL_LOGS = tuple(Path('results/clean') / f'full_{name}.csv' for name in (
    'emphunter', 'killing_two_birds', 'rag',
))
OOF_FILES = {name: DATASET / 'results/retrain' / name / 'oof_predictions.csv'
             for name in ('crosslang', 'malguard')}
FOLDS = DATASET / 'results/retrain/crosslang/folds.csv'
REL_TOL = 1e-9
ABS_TOL = 1e-12


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def normalized(name):
    return re.sub(r'[-_.]+', '-', name).lower()


def csv_rows(repo, path):
    with (repo / path).open(encoding='utf-8', newline='') as stream:
        reader = csv.DictReader(stream)
        for row in reader:
            yield reader.line_num, row


def write_csv(output, name, fields, rows):
    with (output / name).open('w', encoding='utf-8', newline='') as stream:
        writer = csv.writer(stream, lineterminator='\n')
        writer.writerow(fields.split())
        writer.writerows(rows)


def checked_artifact(repo, relative_path, claimed_sha256):
    path = PurePosixPath(relative_path)
    require(relative_path and not path.is_absolute() and '..' not in path.parts,
            'Invalid artifact path in manifest')
    require(re.fullmatch(r'[a-f0-9]{64}', claimed_sha256), 'Invalid manifest digest')
    require((repo / DATASET / path).is_file(), f'Manifest entry missing at {path}')
    return path


def old_group_and_tail(path):
    parts = PurePosixPath(path).parts
    for index, part in enumerate(parts[:-3]):
        if part == 'levels' or part == 'strategies':
            match = re.match(r'([ls])(\d+)-', parts[index + 1])
            if match:
                prefix, number = match.groups()
                return ('v' if prefix == 's' else 'l') + number, parts[-3:]
    raise ValueError('Unrecognized historical prediction path')


def historical_pair_keys(repo, hashes):
    pinned = {}
    for line in (repo / ARCHIVE_LOCK).read_text(encoding='utf-8').splitlines():
        sha, path = line.split(maxsplit=1)
        if path.startswith('BenchMark-Runner/results/clean/'):
            pinned[Path(path).name] = sha
    evidence = []
    for path in HISTORICAL_LOGS:
        require(hashes[path] == pinned.get(path.name), f'Historical log hash mismatch for {path}')
        keys = set()
        for _, row in csv_rows(repo, path):
            group, tail = old_group_and_tail(row['adversarial_path'])
            original = PurePosixPath(row['original_path']).parts[-3:]
            keys.add((group, tail, normalized(original[0]), original[1]))
        require(len(keys) == 7000, f'Expected 7,000 unique historical keys in {path}')
        evidence.append(keys)
    return evidence


def build_pairs(repo, output, variants, historical):
    source = DATASET / 'manifest.csv'
    originals = {}
    release_keys = {}
    for line, row in csv_rows(repo, source):
        name = normalized(row['package_name'])
        key = name, row['version'], row['sha256']
        require(name not in originals, 'Duplicate original package name')
        checked_artifact(repo, row['relative_path'], row['sha256'])
        originals[name] = line, row
        release_keys[key] = name
    require(len(originals) == 10500, 'Unexpected original manifest count')
    malicious = {name for name, (_, row) in originals.items() if row['label'] == 'malicious'}
    require(len(malicious) == 3500, 'Unexpected malicious manifest count')
    matches = {}
    unmatched = {}
    source_counts = Counter()
    historical_identities = set()
    physical_paths = set()
    per_scenario = {}

    def decisions():
        for scenario, manifest in sorted(variants.items()):
            matched = {}
            orphan_keys = set()
            seen = set()
            for line, row in csv_rows(repo, manifest):
                name = normalized(row['package_name'])
                key = name, row['version'], row['original_sha256']
                require(key not in seen, f'Duplicate variant manifest identity in {scenario}')
                seen.add(key)
                path = checked_artifact(repo, row['relative_artifact_path'], row['artifact_sha256'])
                require(path not in physical_paths, f'Repeated variant artifact path in {scenario}')
                physical_paths.add(path)
                decision_id = f'{scenario}:variant:{line}'
                common = (decision_id, scenario, name, row['version'], row['label'],
                          'PROVISIONAL', row['source'], line, row['relative_artifact_path'],
                          row['artifact_sha256'], row['original_sha256'], row['status'])
                if key in release_keys:
                    original_line, original = originals[name]
                    require((original['label'], original['source'], row['status']) ==
                            ('malicious', row['source'], 'OK') and row['label'] == 'malicious',
                            f'Incompatible pair metadata in {scenario}')
                    require(name not in matched, f'Ambiguous strict match in {scenario}')
                    pair_id = f'{scenario}:original:{original_line}'
                    matched[name] = decision_id, pair_id, row['artifact_sha256']
                    source_counts[row['source']] += 1
                    yield (*common, 'MATCHED_PAIR', 'CANDIDATE', 'PAIR_LINEAGE_STATIC_OK',
                           pair_id, original_line, original['relative_path'], original['sha256'],
                           'V2_MANIFEST_PAIR', 0, 'UNKNOWN')
                else:
                    require((row['source'], row['label'], row['status'], row['syntax_ok']) ==
                            ('core', 'malicious', 'STATIC_FAIL', 'False') and row['error'],
                            f'Unexpected unmatched variant in {scenario}')
                    require(key[2] not in original_digests, 'Historical original hash is not absent')
                    historical_key = (scenario, path.parts[-3:], name, row['version'])
                    require(all(historical_key in log for log in historical),
                            'Missing historical key evidence for an orphan')
                    orphan_keys.add(key)
                    yield (*common, 'ORPHAN_VARIANT', 'QUARANTINED',
                           'HISTORICAL_STATIC_FAIL_NO_V2_ORIGINAL', '', '', '', '',
                           'V1_PATH_KEY_ONLY', len(historical), 'UNKNOWN')
            missing = malicious - matched.keys()
            require((len(matched), len(orphan_keys), len(missing)) == (3488, 12, 12),
                    f'Unexpected reconciliation counts in {scenario}')
            require(all(originals[name][1]['source'] == 'core' for name in missing),
                    'A missing original is not core')
            historical_identities.add(frozenset(orphan_keys))
            matches[scenario] = matched
            unmatched[scenario] = missing
            per_scenario[scenario] = {'matched_pairs': len(matched), 'orphan_variants': len(orphan_keys),
                                      'missing_variant_slots': len(missing), 'physical_variants': len(seen)}
            for name in sorted(missing):
                line, original = originals[name]
                yield (f'{scenario}:missing:{line}', scenario, name, original['version'],
                       original['label'], 'PROVISIONAL', original['source'], '', '', '', '', '',
                       'MISSING_VARIANT', 'QUARANTINED', 'NO_V2_VARIANT_ARTIFACT', '', line,
                       original['relative_path'], original['sha256'], 'V2_ORIGINAL_ONLY', 0, 'UNKNOWN')

    original_digests = {row['sha256'] for _, row in originals.values()}
    write_csv(output, 'pair_eligibility.csv',
              'decision_id scenario_id canonical_name package_version observed_label ground_truth_status '
              'cohort variant_manifest_line variant_artifact_path variant_artifact_sha256 '
              'claimed_original_sha256 static_status record_type eligibility_status reason_code '
              'pair_id original_manifest_line original_artifact_path original_artifact_sha256 '
              'provenance_scope historical_log_key_matches behavior_status', decisions())
    require(len(historical_identities) == 1 and len({frozenset(x) for x in unmatched.values()}) == 1,
            'Historical or unresolved identities vary by scenario')
    require(source_counts == {'core': 6832, 'supplement': 42000} and len(physical_paths) == 49000,
            'Unexpected variant totals')
    return originals, matches, unmatched, dict(source_counts), per_scenario


def vectors(repo, path, expected_header=None):
    with (repo / path).open(encoding='utf-8', newline='') as stream:
        reader = csv.reader(stream)
        header = next(reader)
        require(len(header) == 142 and header[0] == 'Package Name', f'Invalid feature header in {path}')
        if expected_header is not None:
            require(header == expected_header, f'Feature schema differs in {path}')
        data = {}
        for row in reader:
            require(len(row) == len(header), f'Invalid feature width in {path}')
            name = normalized(row[0])
            require(name not in data, f'Duplicate feature key in {path}')
            vector = tuple(map(float, row[1:]))
            require(all(map(math.isfinite, vector)), f'Nonfinite feature values in {path}')
            data[name] = reader.line_num, vector
    return header, data


def compare(left, right):
    changed = sum(a != b for a, b in zip(left, right, strict=True))
    outside = sum(not math.isclose(a, b, rel_tol=REL_TOL, abs_tol=ABS_TOL)
                  for a, b in zip(left, right, strict=True))
    return ('OUTSIDE_TOLERANCE' if outside else 'WITHIN_TOLERANCE' if changed else 'EXACT',
            changed, outside)


def build_features(repo, output, merged, raw_dir, originals, matches, missing):
    header, baseline = vectors(repo, merged['baseline'])
    feature_keys = defaultdict(dict)
    lineage_counts = Counter()
    comparison_counts = Counter()
    raw_count = Counter()
    lineage_rows = []
    comparison_rows = []
    schema_id = hashlib.sha256(json.dumps(header, ensure_ascii=False).encode()).hexdigest()
    affected_names = set.union(*missing.values())
    for auxiliary in ('benign_replace.csv', 'pyshftuler.csv', 'restore.csv'):
        _, data = vectors(repo, raw_dir / auxiliary, header)
        require(not (affected_names & data.keys()), 'Unresolved feature occurs in an auxiliary table')

    def comparison_row(kind, scenario, name, left_path, left, right_path, right):
        outcome, changed, outside = compare(left[1], right[1])
        comparison_counts[kind, outcome] += 1
        comparison_rows.append((kind, scenario, name, left_path, left[0], right_path, right[0],
                                outcome, changed, outside))

    for scenario, merged_path in sorted(merged.items()):
        data = baseline if scenario == 'baseline' else vectors(repo, merged_path, header)[1]
        require(data.keys() == originals.keys(), f'Unexpected merged feature names in {scenario}')
        raw_path = raw_dir / merged_path.name
        replacement_path = raw_dir / f'_repl_{merged_path.name}'
        _, raw = vectors(repo, raw_path, header)
        _, replacements = vectors(repo, replacement_path, header)
        expected_names = {name for name, (_, row) in originals.items()
                          if row['source'] == 'supplement' and
                          (scenario == 'baseline' or row['label'] == 'malicious')}
        require(raw.keys() == expected_names and len(replacements) == 29 and
                replacements.keys() <= raw.keys() and not (affected_names & raw.keys()),
                f'Unexpected raw or replacement support in {scenario}')
        for name, (line, vector) in data.items():
            orig_line, original = originals[name]
            row_id = f'{scenario}:{line}'
            decision_id, pair_id = '', ''
            if scenario == 'baseline' or original['label'] == 'benign':
                status, reason = 'EXPECTED_ONLY', 'EXTRACTION_INPUT_UNATTESTED'
                expected_kind, expected_sha = 'ORIGINAL', original['sha256']
            elif name in matches[scenario]:
                status, reason = 'EXPECTED_ONLY', 'EXTRACTION_INPUT_UNATTESTED'
                expected_kind = 'VARIANT'
                decision_id, pair_id, expected_sha = matches[scenario][name]
            else:
                require(name in missing[scenario], f'Unhandled feature provenance in {scenario}')
                status, reason = 'QUARANTINED', 'FEATURE_INPUT_UNRESOLVED'
                expected_kind, expected_sha = '', ''
                decision_id = f'{scenario}:missing:{orig_line}'
                comparison_row('UNRESOLVED_VS_BASELINE', scenario, name, merged_path, (line, vector),
                               merged['baseline'], baseline[name])
            lineage_counts[status, expected_kind] += 1
            feature_keys[scenario][name] = row_id, status
            lineage_rows.append((row_id, scenario, name, original['version'], original['label'],
                                 'PROVISIONAL', original['source'], orig_line, line, decision_id,
                                 pair_id, expected_kind, expected_sha, '', '', '', schema_id,
                                 'UNKNOWN', status, reason))
        for name, vector in replacements.items():
            comparison_row('REPLACEMENT_VS_RAW', scenario, name, replacement_path, vector,
                           raw_path, raw[name])
            comparison_row('REPLACEMENT_VS_MERGED', scenario, name, replacement_path, vector,
                           merged_path, data[name])
        for name, vector in raw.items():
            raw_count['checked'] += 1
            if vector[1] == data[name][1]:
                raw_count['exact'] += 1
            else:
                require(name not in replacements, 'Raw/merged difference overlaps replacement keys')
                comparison_row('RAW_VS_MERGED_DIFFERENCE', scenario, name, raw_path, vector,
                               merged_path, data[name])
    expected_comparisons = {('UNRESOLVED_VS_BASELINE', 'EXACT'): 53,
                            ('UNRESOLVED_VS_BASELINE', 'WITHIN_TOLERANCE'): 4,
                            ('UNRESOLVED_VS_BASELINE', 'OUTSIDE_TOLERANCE'): 111,
                            ('REPLACEMENT_VS_RAW', 'WITHIN_TOLERANCE'): 435,
                            ('REPLACEMENT_VS_MERGED', 'WITHIN_TOLERANCE'): 435,
                            ('RAW_VS_MERGED_DIFFERENCE', 'WITHIN_TOLERANCE'): 43}
    require(comparison_counts == expected_comparisons and raw_count == {'checked': 51000, 'exact': 50957},
            'Unexpected numeric comparison counts')
    require(lineage_counts == {('EXPECTED_ONLY', 'ORIGINAL'): 108500,
                               ('EXPECTED_ONLY', 'VARIANT'): 48832, ('QUARANTINED', ''): 168},
            'Unexpected feature lineage counts')
    write_csv(output, 'feature_lineage.csv',
              'feature_row_id scenario_id canonical_name package_version observed_label ground_truth_status '
              'cohort original_manifest_line source_csv_line pair_decision_id pair_id expected_artifact_kind '
              'expected_artifact_sha256 input_artifact_sha256 extraction_run_id extractor_version '
              'feature_schema_sha256 row_origin lineage_status reason_code', lineage_rows)
    write_csv(output, 'feature_comparisons.csv',
              'comparison_type scenario_id canonical_name left_source left_line right_source right_line '
              'comparison_status changed_columns outside_tolerance_columns', comparison_rows)
    return feature_keys, schema_id, dict(raw_count), len(comparison_rows)


def build_oof(repo, output, feature_keys):
    folds = {}
    for _, row in csv_rows(repo, FOLDS):
        name = normalized(row['package_name'])
        require(name not in folds, 'Duplicate name in historical fold table')
        folds[name] = row['fold'], row['true_label']
    counts = Counter()

    def overlay():
        for source_id, source in sorted(OOF_FILES.items()):
            seen = set()
            for line, row in csv_rows(repo, source):
                name = normalized(row['package_name'])
                scenario = row['variant']
                model, measure = row['model'], row.get('measure', '')
                key = model, measure, scenario, name
                require(key not in seen and folds.get(name) == (row['fold'], row['true_label']),
                        f'Duplicate or inconsistent OOF record in {source_id}')
                seen.add(key)
                feature_row_id, feature_status = feature_keys[scenario][name]
                if feature_status == 'QUARANTINED':
                    eligibility, reason = 'QUARANTINED', 'FEATURE_INPUT_UNRESOLVED'
                else:
                    eligibility, reason = 'HISTORICAL_ONLY', 'OLD_SPLIT_NOT_REMEDIATED'
                counts[source_id, eligibility] += 1
                yield (source_id, line, model, measure, scenario, name, row['fold'], feature_row_id,
                       'HISTORICAL_OLD_SPLIT', eligibility, reason)

    write_csv(output, 'oof_eligibility.csv',
              'source_id source_csv_line model measure scenario_id canonical_name fold feature_row_id '
              'prediction_status eligibility_status reason_code', overlay())
    require(counts == {('crosslang', 'HISTORICAL_ONLY'): 314664, ('crosslang', 'QUARANTINED'): 336,
                       ('malguard', 'HISTORICAL_ONLY'): 157332, ('malguard', 'QUARANTINED'): 168},
            'Unexpected OOF coverage')
    return {source: {status: counts[source, status] for status in ('HISTORICAL_ONLY', 'QUARANTINED')}
            for source in OOF_FILES}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--lock', type=Path, help='Existing r001 sources.sha256 to verify before rebuild')
    args = parser.parse_args()
    repo, output = args.repo.resolve(), args.output.resolve()
    require(not output.is_relative_to(repo / 'datasets'), 'Output must be outside datasets/')
    dataset = repo / DATASET
    variants = {p.parent.name: p.relative_to(repo) for p in (dataset / 'variants').glob('*/manifest.csv')}
    merged = {p.stem: p.relative_to(repo) for p in (dataset / 'features').glob('*.csv')}
    raw_dir = DATASET / 'features/raw'
    raw = {p.relative_to(repo) for p in (repo / raw_dir).glob('*.csv')}
    require(len(variants) == 14 and merged.keys() == variants.keys() | {'baseline'} and len(raw) == 33,
            'Dataset inputs differ from r001')
    sources = {DATASET / 'manifest.csv', *variants.values(), *merged.values(), *raw, *OOF_FILES.values(),
               FOLDS, ARCHIVE_LOCK, *HISTORICAL_LOGS, Path('DATA_QUALITY_RESOLUTION.md'),
               Path('paper-audit/2026-12-03/README.md'), DATASET / 'results/EXPANSION_EVIDENCE.md'}
    hashes = {path: digest(repo / path) for path in sorted(sources)}
    lock_lines = [f'{sha}  {path.as_posix()}\n' for path, sha in hashes.items()]
    lock = ''.join(lock_lines).encode()
    if args.lock:
        require(lock == args.lock.read_bytes(), 'Input paths or SHA-256 differ from r001 source lock')
    output.mkdir(parents=False, exist_ok=False)
    (output / 'sources.sha256').write_bytes(lock)
    historical = historical_pair_keys(repo, hashes)
    originals, matches, missing, pair_sources, pair_groups = build_pairs(repo, output, variants, historical)
    feature_keys, schema_id, raw_counts, num_comparisons = build_features(
        repo, output, merged, raw_dir, originals, matches, missing)
    oof_counts = build_oof(repo, output, feature_keys)
    issues = [
        ('DQ-01', 'IN_PROGRESS', 'PAIR_DECISIONS_MATERIALIZED', 'PENDING_REVIEW',
         'Thiếu digest artifact tại thời điểm chấm V1 và hồ sơ thay danh sách core. '
         'Các cặp khớp V2 mới ở trạng thái CANDIDATE.'),
        ('DQ-02', 'BLOCKED', 'FEATURE_AND_OOF_DECISIONS_MATERIALIZED', 'NOT_MET',
         'Thiếu input digest và log theo phiên trích xuất. Candidate digest chỉ mô tả artifact dự kiến.'),
    ]
    write_csv(output, 'issue_status.csv', 'issue_id status implementation_status acceptance_status remaining_limitation', issues)
    dataset_lock = ''.join(line for line in lock_lines if line.split('  ', 1)[1].startswith(f'{DATASET}/'))
    release = {
        'release_id': 'adverpack-v2-dq01-dq02-r001',
        'schema_version': '1.0.0',
        'decision_rule_version': 'r001',
        'scope': ['DQ-01', 'DQ-02'],
        'dataset_snapshot_id': 'sha256:' + hashlib.sha256(dataset_lock.encode()).hexdigest(),
        'snapshot_id_scope': 'locked dataset metadata sources',
        'source_lock_sha256': hashlib.sha256(lock).hexdigest(),
        'source_file_count': len(hashes),
        'source_references': {
            'original_manifest': (DATASET / 'manifest.csv').as_posix(),
            'variant_manifests': {k: v.as_posix() for k, v in variants.items()},
            'merged_features': {k: v.as_posix() for k, v in merged.items()},
            'oof': {k: v.as_posix() for k, v in OOF_FILES.items()},
            'historical_folds': FOLDS.as_posix(),
            'historical_path_key_evidence': [p.as_posix() for p in HISTORICAL_LOGS],
        },
        'pair_counts': {'physical_original_artifacts': len(originals), 'physical_variant_artifacts': 49000,
                        'matched_pairs': 48832, 'orphan_variants': 168, 'missing_variant_slots': 168,
                        'decision_records': 49168},
        'matched_pairs_by_cohort': pair_sources,
        'pair_counts_by_scenario': pair_groups,
        'feature_counts': {'merged_rows': 157500, 'expected_only': 157332, 'quarantined': 168,
                           'expected_original': 108500, 'expected_variant': 48832,
                           'verified_extraction_inputs': 0, 'comparison_rows': num_comparisons},
        'oof_counts_by_source': oof_counts,
        'oof_prediction_status': 'HISTORICAL_OLD_SPLIT',
        'numeric_comparison': {'representation': 'finite binary64 parsed from CSV',
                               'predicate': 'all(math.isclose(a, b)) coordinatewise',
                               'rel_tol': REL_TOL, 'abs_tol': ABS_TOL,
                               'feature_columns_compared': 141, 'feature_schema_sha256': schema_id,
                               'raw_vs_merged_checked': raw_counts['checked'],
                               'raw_vs_merged_exact': raw_counts['exact'],
                               'limit': 'Compares stored numbers. Establishes neither extraction input nor row origin.'},
    }
    (output / 'release.json').write_text(json.dumps(release, ensure_ascii=False, sort_keys=True, indent=2) + '\n',
                                         encoding='utf-8')
    require(all(digest(repo / path) == sha for path, sha in hashes.items()), 'Input changed during build')


if __name__ == '__main__':
    main()
```

</details>
