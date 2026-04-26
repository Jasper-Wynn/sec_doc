# SecDoc 敏感文档扫描器 - 测试指南

本文档提供完整的测试指南，覆盖环境准备、各文件类型测试、脱敏策略、批量扫描、插件控制和 Office 文件样式保持验证。

---

## 1. 环境准备

### 1.1 Python 环境

确保 Python 3.10+ 已安装：

```bash
python --version
```

### 1.2 虚拟环境

项目使用独立的虚拟环境：

```bash
# 虚拟环境路径
/Users/cjw/.virtualenvs/sec_doc

# 激活虚拟环境
source /Users/cjw/.virtualenvs/sec_doc/bin/activate

# 或直接使用 Python 可执行文件
/Users/cjw/.virtualenvs/sec_doc/bin/python --version
```

### 1.3 安装依赖

```bash
cd /Users/cjw/code/my-git/new/sec_doc
pip install -r requirements.txt
```

### 1.4 安装 spaCy 模型

```bash
python -m spacy download en_core_web_lg
```

验证安装：

```bash
python -c "import spacy; spacy.load('en_core_web_lg'); print('spaCy model loaded successfully')"
```

### 1.5 验证环境

```bash
python main.py --version
# 应输出: CLI version 1.0.0
```

---

## 2. 快速验证

### 2.1 单文件测试命令

```bash
python main.py redact tests/fixtures/test.txt -o tests/output -s mask -v
```

### 2.2 预期输出

执行成功后，应看到：

```
  Processing: tests/fixtures/test.txt
    -> tests/output/test_redacted.txt
            Summary
┏━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━┓
┃ Metric              ┃ Value ┃
┡━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━┩
│ Files processed     │ 1     │
│ Files with findings │ 1     │
│ Total findings      │ 10    │
└─────────────────────┴───────┘
       By Type
┏━━━━━━━━━━━━━━┳━━━━━━━┓
┃ Type         ┃ Count ┃
┡━━━━━━━━━━━━━━╇━━━━━━━┩
│ phone        │ 1     │
│ email        │ 1     │
│ id_card      │ 1     │
│ bank_card    │ 1     │
│ ip_address   │ 1     │
│ url          │ 1     │
│ api_key      │ 2     │
│ jwt          │ 1     │
│ password     │ 1     │
│ github_token │ ...   │
└──────────────┴───────┘

Report saved: tests/output/report_YYYYMMDD_HHMMSS.json
```

### 2.3 预期发现内容

test.txt 包含以下敏感信息（约 10 项）：

| 类型          | 原始值                                                    | 预期脱敏结果 (mask)              |
|-------------|--------------------------------------------------------|-----------------------------|
| Phone       | 13812345678                                             | 138****5678                 |
| Email       | admin@example.com                                       | adm******.com               |
| ID Card     | 110105198801010014                                      | 110***********0014          |
| Bank Card   | 6222021234567890120                                     | 622***********0120          |
| IP Address  | 192.168.1.100                                           | 192.********.100            |
| URL         | mysql://admin:password@192.168.1.100:3306/prod          | mysql*********************  |
| API Key     | sk-proj-1234567890abcdef1234567890abcdef                 | sk-*************...         |
| JWT Token   | eyJhbG...                                               | eyJ*************...         |
| Password    | MyS3cretP@ss!                                           | MyS******!                  |
| GitHub Token | ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij              | ghp*********************ij  |

### 2.4 输出文件验证

检查脱敏后的文件：

```bash
cat tests/output/test_redacted.txt
```

检查 JSON 报告：

```bash
cat tests/output/report_*.json | python -m json.tool
```

---

## 3. 各文件类型测试

### 3.1 纯文本文件 (test.txt)

```bash
python main.py redact tests/fixtures/test.txt -o tests/output -s mask -v
```

**预期结果：**

- 发现数量：约 10 项
- 类型分布：phone, email, id_card, bank_card, ip_address, url, api_key, jwt, password, github_token
- 验证：打开 `tests/output/test_redacted.txt`，确认敏感信息被正确替换

### 3.2 JSON 文件 (test.json)

```bash
python main.py redact tests/fixtures/test.json -o tests/output -s mask -v
```

**预期结果：**

- 发现数量：约 11 项
- 类型：ip_address, email, phone, password, url, api_key, github_token, sensitive_key
- 验证：
  ```bash
  cat tests/output/test_redacted.json
  ```
  确认 JSON 结构完整，敏感值被脱敏

### 3.3 YAML 文件 (test.yaml)

```bash
python main.py redact tests/fixtures/test.yaml -o tests/output -s mask -v
```

**预期结果：**

- 发现数量：约 8 项
- 类型：ip_address, email, phone, url, password, sensitive_key, api_key
- 验证：
  ```bash
  cat tests/output/test_redacted.yaml
  ```
  确认 YAML 缩进和结构保持完整

### 3.4 ENV 文件 (test.env)

```bash
python main.py redact tests/fixtures/test.env -o tests/output -s mask -v
```

**预期结果：**

- 发现数量：约 10 项
- 类型：ip_address, email, phone, password, url, api_key, github_token, sensitive_key
- 验证：
  ```bash
  cat tests/output/test_redacted.env
  ```
  确认键值对结构完整，等号和注释保留

### 3.5 Python 代码文件 (test.py)

```bash
python main.py redact tests/fixtures/test.py -o tests/output -s mask -v
```

**预期结果：**

- 发现数量：约 11 项
- 类型：ip_address, email, phone, id_card, password, url, api_key, jwt, github_token, sensitive_key
- 验证：
  ```bash
  cat tests/output/test_redacted.py
  ```
  确认：
    - 代码缩进保留
    - 字符串引号保留
    - 注释保留
    - 脱敏仅替换敏感值

### 3.6 Word 文档 (test.docx)

```bash
python main.py redact tests/fixtures/test.docx -o tests/output -s mask -v
```

**预期结果：**

- 发现数量：与 test.txt 类似（约 10 项）
- 验证：
  ```bash
  open tests/output/test_redacted.docx  # macOS
  # 或用 LibreOffice/Microsoft Word 打开
  ```
  确认：
    - 文档内容正确脱敏
    - **粗体、斜体、下划线等样式保留**
    - 段落结构保留

### 3.7 Excel 工作簿 (test.xlsx)

```bash
python main.py redact tests/fixtures/test.xlsx -o tests/output -s mask -v
```

**预期结果：**

- 发现数量：取决于单元格内容
- 验证：
  ```bash
  open tests/output/test_redacted.xlsx
  ```
  确认：
    - 单元格值被脱敏
    - **单元格格式（粗体、颜色、边框）保留**
    - 公式和结构保留

### 3.8 PowerPoint 演示文稿 (test.pptx)

```bash
python main.py redact tests/fixtures/test.pptx -o tests/output -s mask -v
```

**预期结果：**

- 发现数量：取决于幻灯片内容
- 验证：
  ```bash
  open tests/output/test_redacted.pptx
  ```
  确认：
    - 幻灯片文本被脱敏
    - **幻灯片布局、样式保留**
    - 图片和图表保留

---

## 4. 脱敏策略测试

### 4.1 mask 策略（默认）

保留首尾字符，中间用星号替换：

```bash
python main.py redact tests/fixtures/test.txt -o tests/output -s mask -v
```

**效果示例：**

- `13812345678` → `138****5678`
- `admin@example.com` → `adm******.com`
- `sk-proj-1234567890abcdef` → `sk-*************...`
- `MyS3cretP@ss!` → `MyS******!`

### 4.2 full 策略

全部替换为星号：

```bash
python main.py redact tests/fixtures/test.txt -o tests/output -s full -v
```

**效果示例：**

- `13812345678` → `************`
- `admin@example.com` → `*******************`

### 4.3 partial 策略

保留首尾各 2 个字符：

```bash
python main.py redact tests/fixtures/test.txt -o tests/output -s partial -v
```

**效果示例：**

- `13812345678` → `13********78`
- `admin@example.com` → `ad********.com`

### 4.4 hash 策略

使用 SHA256 哈希值前 16 位替换：

```bash
python main.py redact tests/fixtures/test.txt -o tests/output -s hash -v
```

**效果示例：**

- `13812345678` → `a7f8b3d2e1c4...` (SHA256 前 16 位)

---

## 5. 批量目录扫描测试

### 5.1 递归扫描

```bash
python main.py redact tests/fixtures/ -o tests/output -r -s mask
```

**预期结果：**

- 处理文件数：8 个
- 总发现数：60+ 项
- 输出文件：8 个脱敏文件 + 1 个汇总报告

### 5.2 非递归扫描

```bash
python main.py redact tests/fixtures/ -o tests/output -s mask
```

**预期结果：**

- 仅处理 fixtures 目录下的文件（不包含子目录）

### 5.3 排除特定模式

```bash
python main.py redact tests/fixtures/ -o tests/output -r -s mask --exclude "*.log" --exclude "temp_*"
```

---

## 6. 插件控制测试

### 6.1 列出所有插件

```python
from scanner.engine import create_default_engine

engine = create_default_engine()
plugins = engine.list_plugins()

for p in plugins:
    status = "Y" if p['enabled'] else "N"
    print(f"{status} {p['name']:15} | {p['type']:15} | {p['description']}")
```

**预期输出（8 个插件）：**

```
Y phone           | phone           | Phone numbers: Chinese mobile, landline, 400, international
Y id_card         | id_card         | Chinese 18-digit ID card with checksum validation
Y bank_card       | bank_card       | Bank card numbers (16-19 digits) with Luhn validation
Y api_key         | api_key         | API keys: GitHub, AWS, Stripe, Slack, SendGrid, generic
Y password        | password        | Password patterns in text and config files
Y jwt             | jwt             | JSON Web Tokens (eyJ...)
Y url             | url             | URLs containing sensitive paths or query parameters
Y sensitive_key   | sensitive_key   | Values under sensitive key names (password=, token=, secret=, etc.)
```

**说明：** email、ip_address、credit_card 由 Presidio 内置引擎直接处理，不需要独立插件文件。

### 6.2 仅启用特定插件

```python
from scanner.engine import create_default_engine

engine = create_default_engine()
engine.enable_only(['phone', 'email'])

# 验证
for p in engine.list_plugins():
    print(f"{p['name']}: enabled={p['enabled']}")
```

**预期输出：** 只有 phone 和 email 插件为 True

### 6.3 测试单个插件

```python
from scanner.engine import create_default_engine

engine = create_default_engine()
engine.enable_only(['phone'])

text = "Contact: 13812345678 or 010-12345678"
matches = engine.scan_text(text)

for m in matches:
    print(f"Found: {m.value} at {m.start}-{m.end} (confidence: {m.confidence})")
```

**预期输出：**

```
Found: 13812345678 at 9-20 (confidence: 1.0)
Found: 010-12345678 at 24-35 (confidence: 1.0)
```

---

## 7. 新增插件验证

### 7.1 创建测试插件

创建文件 `plugins/test_plugin.py`：

```python
"""Test plugin for demonstration."""
import re
from scanner.plugin_interface import DetectorPlugin, rule


@rule(
    name="test_plugin",
    type="test_secret",
    description="Test plugin for detecting TEST_SECRET patterns",
    priority=100,
)
class TestSecretPlugin(DetectorPlugin):
    _patterns = [
        re.compile(r'TEST_SECRET[_-]?[A-Z0-9]{16}'),
    ]
```

### 7.2 验证插件加载

```python
from scanner.engine import create_default_engine

engine = create_default_engine()
plugins = engine.list_plugins()

# 检查是否加载
test_plugin = next((p for p in plugins if p['name'] == 'test_plugin'), None)
if test_plugin:
    print(f"Plugin loaded: {test_plugin}")
else:
    print("Plugin not found")
```

### 7.3 验证插件检测

创建测试文件 `tests/test_plugin_input.txt`：

```
This is a test.
The secret is TEST_SECRET_ABC1234567890.
End of test.
```

运行测试：

```bash
python main.py redact tests/test_plugin_input.txt -o tests/output -s mask -v
```

**预期输出：** 检测到 1 个 `test_secret` 类型

---

## 8. Office 文件样式保持验证

### 8.1 Word 文档样式验证

**步骤：**

1. 创建包含丰富样式的 test.docx：
    - 粗体文本
    - 斜体文本
    - 下划线文本
    - 不同字体大小
    - 颜色文本

2. 运行脱敏：
   ```bash
   python main.py redact tests/fixtures/test.docx -o tests/output -s mask
   ```

3. 在 Microsoft Word 或 LibreOffice 中打开原始和脱敏文件

4. **验证清单：**
    - [ ] 粗体样式保留
    - [ ] 斜体样式保留
    - [ ] 下划线样式保留
    - [ ] 字体名称保留
    - [ ] 字体大小保留
    - [ ] 文本颜色保留
    - [ ] 段落对齐保留
    - [ ] 列表格式保留

### 8.2 Excel 工作簿样式验证

**步骤：**

1. 创建包含格式化的 test.xlsx：
    - 粗体单元格
    - 背景颜色
    - 边框样式
    - 数字格式
    - 合并单元格

2. 运行脱敏：
   ```bash
   python main.py redact tests/fixtures/test.xlsx -o tests/output -s mask
   ```

3. 在 Microsoft Excel 或 LibreOffice Calc 中打开原始和脱敏文件

4. **验证清单：**
    - [ ] 单元格值被正确脱敏
    - [ ] 粗体格式保留
    - [ ] 背景颜色保留
    - [ ] 边框样式保留
    - [ ] 数字格式保留
    - [ ] 合并单元格保留
    - [ ] 列宽保留

### 8.3 PowerPoint 演示文稿样式验证

**步骤：**

1. 创建包含格式化的 test.pptx：
    - 标题样式
    - 正文样式
    - 不同文本框
    - 幻灯片布局

2. 运行脱敏：
   ```bash
   python main.py redact tests/fixtures/test.pptx -o tests/output -s mask
   ```

3. 在 Microsoft PowerPoint 或 LibreOffice Impress 中打开原始和脱敏文件

4. **验证清单：**
    - [ ] 幻灯片文本被正确脱敏
    - [ ] 幻灯片布局保留
    - [ ] 文本框位置保留
    - [ ] 字体样式保留
    - [ ] 颜色方案保留
    - [ ] 图片和形状保留

---

## 9. 报告验证

### 9.1 JSON 报告

```bash
python main.py redact tests/fixtures/test.txt -o tests/output --report-format json -v
```

验证 JSON 结构：

```bash
cat tests/output/report_*.json | python -m json.tool | head -50
```

**预期字段：**

- `file`: 原始文件路径
- `redacted_file`: 脱敏文件路径
- `matches`: 匹配列表
    - `type`: 敏感信息类型（如 phone, email, id_card, bank_card, ip_address, url, api_key, jwt, password, sensitive_key）
    - `value`: 原始值
    - `start`: 起始位置
    - `end`: 结束位置
    - `confidence`: 置信度
- `status`: 处理状态

### 9.2 文本报告

```bash
python main.py redact tests/fixtures/test.txt -o tests/output --report-format text -v
```

---

## 10. 干运行模式（仅扫描不脱敏）

```bash
python main.py scan tests/fixtures/test.txt -o tests/output -v
```

**预期行为：**

- 不生成脱敏文件
- 仅生成包含扫描结果的报告
- 适用于审计和分析场景

---

## 11. 完整测试清单

```bash
# 环境准备
source /Users/cjw/.virtualenvs/sec_doc/bin/activate
pip install -r requirements.txt
python -m spacy download en_core_web_lg

# 单文件测试
python main.py redact tests/fixtures/test.txt -o tests/output -s mask -v
python main.py redact tests/fixtures/test.json -o tests/output -s mask -v
python main.py redact tests/fixtures/test.yaml -o tests/output -s mask -v
python main.py redact tests/fixtures/test.env -o tests/output -s mask -v
python main.py redact tests/fixtures/test.py -o tests/output -s mask -v
python main.py redact tests/fixtures/test.docx -o tests/output -s mask -v
python main.py redact tests/fixtures/test.xlsx -o tests/output -s mask -v
python main.py redact tests/fixtures/test.pptx -o tests/output -s mask -v

# 脱敏策略测试
python main.py redact tests/fixtures/test.txt -o tests/output -s full -v
python main.py redact tests/fixtures/test.txt -o tests/output -s partial -v
python main.py redact tests/fixtures/test.txt -o tests/output -s hash -v

# 批量扫描测试
python main.py redact tests/fixtures/ -o tests/output -r -s mask

# 干运行测试
python main.py scan tests/fixtures/ -o tests/output -r -v

# 验证输出
ls -la tests/output/
```

---

## 12. 常见问题排查

### 问题 1：spaCy 模型加载失败

```bash
# 解决方案
python -m spacy download en_core_web_lg
```

### 问题 2：权限错误

```bash
# 解决方案：确保输出目录可写
mkdir -p tests/output
chmod 755 tests/output
```

### 问题 3：Office 文件无法处理

```bash
# 确保安装了 python-docx
pip install python-docx openpyxl python-pptx
```

---

## 附录：测试数据敏感信息类型总结

| 类型          | 示例模式                                        | 来源                   |
|-------------|---------------------------------------------|----------------------|
| Phone       | 13812345678                                 | phone.py             |
| Email       | admin@example.com                           | Presidio 内置         |
| ID Card     | 110105198801010014                          | id_card.py           |
| Bank Card   | 6222021234567890120                         | bank_card.py         |
| IP Address  | 192.168.1.100                               | Presidio 内置         |
| URL         | mysql://admin:password@192.168.1.100:3306/prod | url.py               |
| API Key     | sk-proj-1234567890abcdef1234567890abcdef    | api_key.py           |
| JWT         | eyJhbG...                                   | jwt.py               |
| Password    | MyS3cretP@ss!                               | password.py          |
| GitHub Token | ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij  | api_key.py           |
| Sensitive Key | sensitive_key 类型检测（password=, token= 等） | sensitive_key.py     |
| Credit Card | 4532...                                     | Presidio 内置         |
