# SecDoc 测试指南

本文档基于当前代码和当前分支行为，不保留旧版失真的预期数字。

---

## 1. 环境

推荐使用项目虚拟环境：

```bash
/Users/cjw/.virtualenvs/sec_doc/bin/python --version
```

如果依赖未安装：

```bash
cd /Users/cjw/code/my-git/new/sec_doc
/Users/cjw/.virtualenvs/sec_doc/bin/pip install -r requirements.txt
```

---

## 2. 快速运行

### 2.1 直接跑全量样例

```bash
python scripts/run_fixture_redact.py
```

脚本会：

- 扫描 `tests/fixtures`
- 生成脱敏结果
- 输出到 `tests/manual_runs/<timestamp>/`

### 2.2 手动执行 CLI

```bash
/Users/cjw/.virtualenvs/sec_doc/bin/python main.py redact tests/fixtures -o /tmp/secdoc_verify -r -s mask -v
```

---

## 3. 自动化测试

当前仓库已经补了最关键的回归测试：

- [tests/test_redaction_behavior.py](/Users/cjw/code/my-git/new/sec_doc/tests/test_redaction_behavior.py:1)

运行：

```bash
/Users/cjw/.virtualenvs/sec_doc/bin/python -m unittest tests.test_redaction_behavior
```

当前覆盖：

1. YAML 中结构化字段必须整段脱敏
2. XLSX 中两条身份证号都必须脱敏，包括校验位不合法但格式像身份证的那条

---

## 4. 当前全量 fixtures 预期

在当前实现下，执行：

```bash
/Users/cjw/.virtualenvs/sec_doc/bin/python main.py redact tests/fixtures -o /tmp/secdoc_verify -r -s mask -v
```

应得到：

- `Files processed = 8`
- `Files with findings = 8`
- `Total findings = 63`

当前类型分布通常为：

```text
ip_address    11
api_key       11
phone         10
email          9
id_card        5
password       5
url            5
sensitive_key  3
jwt            2
bank_card      1
person         1
```

如果数字有小幅波动，先检查：

- 是否修改了插件规则
- 是否修改了结构化字段扫描逻辑
- 是否修改了去重逻辑

---

## 5. 重点人工检查项

## 5.1 YAML

文件：

- `tests/fixtures/test.yaml`

输出中需要重点确认：

- `password` 整段被遮挡
- `jwt_secret` 整段被遮挡
- `api_key` 整段被遮挡
- `phone` 整段被遮挡

当前预期类似：

```yaml
password: ***************
jwt_secret: ***********************
api_key: *******************
phone: ***********
```

## 5.2 XLSX

文件：

- `tests/fixtures/test.xlsx`

需要重点确认：

- `D2` 被脱敏
- `D3` 也被脱敏

当前预期类似：

```text
D2 -> 110***********0014
D3 -> 320***********2345
```

## 5.3 Python / ENV / JSON

结构化值需要检查是否是整段脱敏，而不是只遮局部：

- `DB_PASSWORD`
- `CONNECTION_STRING`
- `API_KEY`
- `GITHUB_TOKEN`
- `jwt_secret`

---

## 6. 单文件调试命令

### 文本文件

```bash
/Users/cjw/.virtualenvs/sec_doc/bin/python main.py redact tests/fixtures/test.txt -o /tmp/out_txt -s mask -v
```

### JSON

```bash
/Users/cjw/.virtualenvs/sec_doc/bin/python main.py redact tests/fixtures/test.json -o /tmp/out_json -s mask -v
```

### YAML

```bash
/Users/cjw/.virtualenvs/sec_doc/bin/python main.py redact tests/fixtures/test.yaml -o /tmp/out_yaml -s mask -v
```

### ENV

```bash
/Users/cjw/.virtualenvs/sec_doc/bin/python main.py redact tests/fixtures/test.env -o /tmp/out_env -s mask -v
```

### Python

```bash
/Users/cjw/.virtualenvs/sec_doc/bin/python main.py redact tests/fixtures/test.py -o /tmp/out_py -s mask -v
```

### XLSX

```bash
/Users/cjw/.virtualenvs/sec_doc/bin/python main.py redact tests/fixtures/test.xlsx -o /tmp/out_xlsx -s mask -v
```

---

## 7. 调试建议

### 命中数量下降时

优先检查：

- `utils/common.py`
- `handlers/config_handler.py`
- `handlers/code_handler.py`
- `scanner/presidio_engine.py`

### 结构化字段露出前后缀时

优先检查：

- `utils/redaction.py`
- `structured_full_value` metadata 是否还在

### Excel 身份证漏报时

优先检查：

- `plugins/id_card.py`
- `handlers/office_handler.py`

---

## 8. 当前测试目标

当前项目测试目标不是“误报最少”，而是：

- 配置/代码结构化值尽量不漏
- 关键 fixture 行为稳定
- 重构后不回归

因此当前更重要的是锁住这些行为：

1. 结构化字段优先插件
2. 结构化字段整段脱敏
3. 身份证格式兜底识别
4. Office 输出不回归
