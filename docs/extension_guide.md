# SecDoc 能力扩展指南

本指南详细介绍如何通过插件、处理器、策略等方式扩展 sec_doc 项目的敏感信息检测与脱敏能力。所有内容均基于当前代码库的实际实现。

---

## 架构概览

```mermaid
graph TB
    CLI["cli.py<br/>命令行入口"]
    FD["file_dispatcher.py<br/>文件分发器"]
    SE["scanner/engine.py<br/>ScannerEngine (别名)"]
    PE["scanner/presidio_engine.py<br/>PresidioScannerEngine"]
    PI["scanner/plugin_interface.py<br/>DetectorPlugin + PluginLoader"]
    PL["plugins/<br/>插件目录"]
    CH["handlers/code_handler.py<br/>CodeHandler"]
    CFH["handlers/config_handler.py<br/>Json/Yaml/Toml/Ini/Env"]
    PH["handlers/plaintext_handler.py<br/>PlainTextHandler"]
    OH["handlers/office_handler.py<br/>Docx/Xlsx/PptxHandler"]
    PA["Presidio AnalyzerEngine"]
    PER["PluginEntityRecognizer<br/>插件→Presidio桥接"]

    CLI --> FD
    CLI --> SE
    SE --> PE
    PE --> PI
    PI --> PL
    PE --> PA
    PA --> PER
    PER --> PL
    FD --> CH
    FD --> CFH
    FD --> PH
    FD --> OH

    style PL fill:#e8f5e9
    style PER fill:#fff3e0
    style PA fill:#e3f2fd
```

### 核心组件

| 组件 | 职责 |
|------|------|
| `PresidioScannerEngine` | 核心引擎，整合 Presidio 内置识别器 + 自定义插件 |
| `PluginEntityRecognizer` | 桥接层，将 `DetectorPlugin` 包装为 Presidio `EntityRecognizer`，直接调用 `plugin.detect()` |
| `DetectorPlugin` | 插件基类，提供默认 `detect()` 循环、`_validate`、`_exclude` 支持 |
| `PluginLoader` | 插件加载器，自动发现 `plugins/` 目录下的所有插件 |
| `file_dispatcher` | 文件分发器，根据扩展名选择对应的 Handler |

### Presidio 内置识别器

Presidio 内置识别器直接由 `AnalyzerEngine` 提供，无需自定义插件：

| 实体类型 | Presidio 实体 | 说明 |
|----------|--------------|------|
| `email` | `EMAIL_ADDRESS` | 邮箱地址 |
| `ip_address` | `IP_ADDRESS` | IP 地址 |
| `credit_card` | `CREDIT_CARD` | 信用卡号 |
| `person` | `PERSON` | 人名 |
| `location` | `LOCATION` | 地理位置 |
| `ssn` | `US_SSN` | 美国社会安全号 |

### 自定义插件一览

| 插件名 | 类型 | 优先级 | 说明 |
|--------|------|--------|------|
| `phone` | `phone` | 10 | 中国手机号、座机、400、国际号码 |
| `id_card` | `id_card` | 5 | 中国18位身份证号（含校验码验证） |
| `bank_card` | `bank_card` | 20 | 银行卡号 16-19 位（含 Luhn 校验） |
| `sensitive_key` | `sensitive_key` | 8 | 敏感配置键值（password=, token= 等） |
| `api_key` | `api_key` | 30 | API 密钥（GitHub/AWS/Stripe/Slack/SendGrid/通用） |
| `password` | `password` | 35 | 密码字段值模式 |
| `jwt` | `jwt` | 40 | JSON Web Token（eyJ...） |
| `url` | `url` | 45 | 含敏感路径或嵌入凭据的 URL |

---

## 1. 插件扩展（新增敏感信息检测器）

### 插件创建流程

```mermaid
flowchart TD
    A["确定检测目标"] --> B{"需要复杂逻辑？"}
    B -->|"否，仅需正则"| C["方式1: 仅 _patterns"]
    B -->|"需要校验"| D["方式2: _patterns + _validate"]
    B -->|"多模式/捕获组"| E["方式3: 自定义 detect()"]
    B -->|"动态模式"| F["方式4: __init__ 动态构建"]

    C --> G["@rule 装饰器<br/>设置 name/type/priority"]
    D --> G
    E --> G
    F --> G

    G --> H["继承 DetectorPlugin"]
    H --> I["保存到 plugins/ 目录"]
    I --> J["PluginLoader 自动发现并加载"]
    J --> K["PluginEntityRecognizer 包装注册到 Presidio"]

    style C fill:#c8e6c9
    style D fill:#c8e6c9
    style E fill:#fff9c4
    style F fill:#fff9c4
    style K fill:#bbdefb
```

### 1.1 最简插件 -- 仅需正则表达式

只需定义 `@rule` 装饰器和 `_patterns` 属性。基类 `DetectorPlugin` 自动实现 `detect()` 方法。

```python
# plugins/phone.py
import re
from scanner.plugin_interface import DetectorPlugin, rule

@rule(
    name="phone",
    type="phone",
    description="Phone numbers: Chinese mobile, landline, 400, international",
    priority=10,
)
class PhonePlugin(DetectorPlugin):
    _patterns = [
        re.compile(r'(?<!\d)(1[3-9]\d{9})(?!\d)'),
        re.compile(r'(?<!\d)(0[1-9]\d{1,2}[-\s]?\d{7,8})(?!\d)'),
        re.compile(r'(?<!\d)(400[-\s]?\d{3}[-\s]?\d{4})(?!\d)'),
        re.compile(r'(?<!\d)(\+\d{1,3}[-\s]?\(?\d{1,4}\)?[-\s]?\d{1,4}[-\s]?\d{1,9})(?!\d)'),
    ]
```

**使用方式**：
1. 将代码保存为 `plugins/phone.py`
2. 引擎初始化时自动加载（`PluginLoader.discover()` 扫描 `plugins/*.py`）
3. 匹配到的内容类型为 `phone`，所有匹配置信度为 1.0

---

### 1.2 带 `_validate` 的插件

当正则匹配后需要额外校验时，实现 `_validate()` 方法。

```python
# plugins/id_card.py
import re
from scanner.plugin_interface import DetectorPlugin, rule

@rule(
    name="id_card",
    type="id_card",
    description="Chinese 18-digit ID card with checksum validation",
    priority=5,
)
class IDCardPlugin(DetectorPlugin):
    _patterns = [re.compile(r'(?<!\d)(\d{17}[\dXx])(?!\d)')]

    _WEIGHTS = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
    _CHECK = '10X98765432'

    def _validate(self, value: str) -> bool:
        s = value.upper()
        if len(s) != 18 or not s[:17].isdigit() or s[17] not in '0123456789X':
            return False
        try:
            y, m, d = int(s[6:10]), int(s[10:12]), int(s[12:14])
            if not (1900 <= y <= 2100 and 1 <= m <= 12 and 1 <= d <= 31):
                return False
        except ValueError:
            return False
        total = sum(int(s[i]) * self._WEIGHTS[i] for i in range(17))
        return self._CHECK[total % 11] == s[17]
```

**工作流程**：
1. 正则表达式匹配 18 位数字（最后一位可为 X）
2. 基类 `detect()` 对每个匹配调用 `_validate(value)`
3. 仅保留 `_validate()` 返回 `True` 的结果
4. 同时验证日期有效性（年月日范围检查）

**另一个示例 -- 银行卡 Luhn 校验**：

```python
# plugins/bank_card.py
@rule(name="bank_card", type="bank_card", description="Bank card numbers (16-19 digits)", priority=20)
class BankCardPlugin(DetectorPlugin):
    _patterns = [
        re.compile(r'(?<!\d)(\d{16,19})(?!\d)'),
        re.compile(r'(?<!\d)(\d{4}[-\s]\d{4}[-\s]\d{4}[-\s]\d{4}[-\s]?\d{0,3})(?!\d)'),
    ]

    def _validate(self, value: str) -> bool:
        digits = re.sub(r'[\s-]', '', value)
        if not digits.isdigit() or not (16 <= len(digits) <= 19):
            return False
        total = 0
        for i, ch in enumerate(digits[::-1]):
            n = int(ch)
            if i % 2 == 1:
                n = n * 2 - 9 if n > 9 else n * 2
            total += n
        return total % 10 == 0
```

---

### 1.3 带 `_exclude` 的插件

使用 `_exclude` 集合排除误报。

```python
# plugins/password.py
import re
from scanner.plugin_interface import DetectorPlugin, rule

@rule(
    name="password",
    type="password",
    description="Password patterns in text and config files",
    priority=35,
)
class PasswordPlugin(DetectorPlugin):
    _patterns = [
        (re.compile(r'(?i)(?:password|passwd|pwd|pass)\s*(?:=|:)\s*["\']?([^\s\'"<>;]{4,30})'), True),
        (re.compile(r'(?i)["\']password["\']\s*:\s*["\']([^"\']{4,30})["\']'), True),
    ]
    _exclude = {'true', 'false', 'null', 'yes', 'no', 'your_password', 'changeme', 'example'}
```

**工作原理**：基类 `detect()` 在正则匹配后，检查匹配值（忽略引号和大小写）是否在 `_exclude` 集合中，匹配则过滤。

---

### 1.4 自定义 `detect()` 的插件

对于复杂检测逻辑（多模式 + 捕获组），完全重写 `detect()` 方法。

```python
# plugins/api_key.py
import re
from scanner.plugin_interface import DetectorPlugin, rule

@rule(
    name="api_key",
    type="api_key",
    description="API keys: GitHub, AWS, Stripe, Slack, SendGrid, generic",
    priority=30,
)
class APIKeyPlugin(DetectorPlugin):
    _patterns = [
        (re.compile(r'ghp_[a-zA-Z0-9]{36}'), 1.0),
        (re.compile(r'gho_[a-zA-Z0-9]{36}'), 1.0),
        (re.compile(r'(?:pk|sk|tk)_(?:live|test|proj)_[a-zA-Z0-9]{24,}'), 1.0),
        (re.compile(r'(?:sk|pk|tk)-(?:proj|live|test)-[a-zA-Z0-9]{20,}'), 1.0),
        (re.compile(r'xox[pbar]-[0-9]{12}-[0-9]{12}-[0-9]{12}-[a-z0-9]{32}'), 1.0),
        (re.compile(r'SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}'), 1.0),
        (re.compile(r'AKIA[A-Z0-9]{16}'), 0.95),
        (re.compile(r'(?i)(?:api[_-]?key|apikey)\s*[:=]\s*["\']?([a-zA-Z0-9_\-]{20,})'), 0.7),
        (re.compile(r'(?i)secret\s*[:=]\s*["\']?([a-zA-Z0-9_\-]{20,})'), 0.6),
    ]

    def detect(self, text: str, offset: int = 0) -> list:
        from scanner.models import SensitiveMatch
        matches = []
        for entry in self._patterns:
            pat, conf = entry if isinstance(entry, tuple) else (entry, 1.0)
            for m in pat.finditer(text):
                # 优先使用捕获组1，否则使用整个匹配
                v = m.group(1) if m.lastindex and m.group(1) else m.group()
                s = (m.start(1) if m.lastindex else m.start()) + offset
                e = (m.end(1) if m.lastindex else m.end()) + offset
                matches.append(SensitiveMatch(
                    type=self.meta.type, value=v, start=s, end=e, confidence=conf))
        return matches
```

**关键技巧**：
- 使用 `(pattern, confidence)` 元组为每个模式设置不同置信度
- 在正则中使用 `(...)` 捕获组，只提取组内内容作为敏感值
- 自定义 `detect()` 方法完全控制匹配逻辑，不经过基类的 `_validate` / `_exclude` 流程

---

### 1.5 带 `__init__` 动态构建的插件

在初始化时根据配置动态生成 `_patterns`。注意 `type` 字段为 `"sensitive_key"`（而非旧的 `"other"`）。

```python
# plugins/sensitive_key.py
import re
from scanner.plugin_interface import DetectorPlugin, rule

@rule(
    name="sensitive_key",
    type="sensitive_key",
    description="Values under sensitive key names (password=, token=, secret=, etc.)",
    priority=8,
)
class SensitiveKeyPlugin(DetectorPlugin):
    _SENSITIVE_KEYS = [
        'password', 'passwd', 'pwd', 'secret', 'token', 'api_key', 'apikey',
        'private_key', 'credential', 'auth', 'access_key', 'secret_key',
        'session_key', 'encryption_key', 'database_url', 'db_password',
        'jwt_secret', 'signing_key', 'api_secret', 'access_token',
        'refresh_token', 'client_secret', 'webhook_secret', 'aws_secret',
        'ssh_key', 'passphrase', 'license_key',
    ]

    def __init__(self):
        super().__init__()
        key_group = '|'.join(re.escape(k) for k in self._SENSITIVE_KEYS)
        self._patterns = [
            # shell/env 格式: key=value
            (re.compile(rf'(?i)(?:^|(?<=\s))({key_group})\s*(?:=|:)\s*["\']?([^\s\'"<>;,\{{\]]{{4,100}})', re.MULTILINE), True),
            # JSON 格式: "key": "value"
            (re.compile(rf'(?i)["\']({key_group})["\']\s*:\s*["\']([^"\']{{4,100}})["\']'), True),
        ]

    def detect(self, text: str, offset: int = 0) -> list:
        from scanner.models import SensitiveMatch
        matches = []
        for entry in self._patterns:
            pat, _ = entry if isinstance(entry, tuple) else (entry, False)
            for m in pat.finditer(text):
                key = m.group(1)
                value = m.group(2)
                vs, ve = m.start(2), m.end(2)
                matches.append(SensitiveMatch(
                    type=self.meta.type, value=value,
                    start=vs + offset, end=ve + offset, confidence=0.9,
                    metadata={"key": key, "reason": "sensitive_key"}))
        return matches
```

**与旧版区别**：
- `type` 从 `"other"` 改为 `"sensitive_key"`，便于精准匹配和去重
- 不再需要 `SENSITIVE_KEY_PATTERNS` 配置，键名列表直接内置于插件
- `detect()` 提取的是值（group 2），而非键名本身

---

### 1.6 `_patterns` 格式详解

| 格式 | 用途 | 示例 |
|------|------|------|
| `re.compile(...)` | 固定 1.0 置信度，匹配整个正则 | `re.compile(r'1[3-9]\d{9}')` |
| `(re.compile(...), float)` | 自定义置信度 | `(re.compile(r'AKIA[A-Z0-9]{16}'), 0.95)` |
| `(re.compile(...), True)` | 提取捕获组 1 作为敏感值 | `(re.compile(r'pwd=(\w+)'), True)` |

混合使用示例：

```python
_patterns = [
    re.compile(r'\d{11}'),                          # 简单格式
    (re.compile(r'AKIA[A-Z0-9]{16}'), 0.95),       # 带置信度
    (re.compile(r'key\s*[:=]\s*(\w+)'), True),     # 带捕获组
]
```

---

### 插件 detect() 生命周期

```mermaid
flowchart TD
    A["Presidio AnalyzerEngine.analyze()"] --> B["PluginEntityRecognizer.analyze()"]
    B --> C["检查 entity type 是否匹配"]
    C -->|"不匹配"| D["返回空列表"]
    C -->|"匹配"| E["调用 plugin.detect(text, offset=0)"]

    E --> F{"插件是否重写了 detect()？"}
    F -->|"是（api_key, sensitive_key）"| G["执行自定义逻辑<br/>直接返回 matches"]
    F -->|"否（使用基类默认）"| H["遍历 _patterns"]

    H --> I{"entry 格式？"}
    I -->|"re.Pattern"| J["confidence=1.0, use_group=False"]
    I -->|"(pattern, float)"| K["confidence=float, use_group=False"]
    I -->|"(pattern, True)"| L["confidence=1.0, use_group=True"]

    J --> M["finditer 匹配"]
    K --> M
    L --> M

    M --> N{"有 _validate？"}
    N -->|"有"| O["_validate(value) == True？"]
    N -->|"无"| P{"有 _exclude？"}
    O -->|"通过"| P
    O -->|"未通过"| Q["跳过"]
    P -->|"有且在集合中"| Q
    P -->|"无或不在集合中"| R["构建 SensitiveMatch"]
    R --> S["返回 matches 列表"]

    G --> S

    S --> T["PluginEntityRecognizer<br/>转换为 RecognizerResult"]
    T --> U["返回给 Presidio AnalyzerEngine"]

    style G fill:#fff9c4
    style R fill:#c8e6c9
    style T fill:#bbdefb
```

---

## 2. 文件处理器扩展（新增文件格式）

### 当前处理器架构

```mermaid
graph LR
    FD["file_dispatcher.py"] -->|"根据扩展名"| MAP["FILE_TYPE_MAP"]
    MAP --> CODE[".py/.js/.java/.go/.rs/.c/.cpp/.sh"]
    MAP --> CONFIG[".json/.yaml/.toml/.ini/.env"]
    MAP --> PLAIN[".txt/.md/.log/.csv"]
    MAP --> OFFICE[".docx/.xlsx/.pptx"]

    CODE --> CH["CodeHandler<br/>tree-sitter AST + 插件直调"]
    CONFIG --> CFH["Json/Yaml/Toml/Ini/EnvHandler"]
    PLAIN --> PTH["PlainTextHandler"]
    OFFICE --> OH["Docx/Xlsx/PptxHandler"]

    style CH fill:#e8f5e9
    style CFH fill:#e3f2fd
    style PTH fill:#fff3e0
    style OH fill:#fce4ec
```

### CodeHandler 两阶段扫描

CodeHandler 是最复杂的处理器，采用两阶段扫描策略：

```mermaid
flowchart TD
    A["CodeHandler.scan()"] --> B["tree-sitter 解析 AST"]
    B --> C["Phase 1: AST 扫描"]
    C --> D["遍历 string/comment 节点"]
    D --> E["scanner_engine.scan_text()<br/>对每个节点文本扫描"]

    E --> F["Phase 2: 逐行直调插件"]
    F --> G["逐行迭代源代码"]
    G --> H["遍历 enabled_plugins"]
    H --> I["plugin.detect(line, offset)"]
    I --> J{"与 Phase 1 结果重叠？"}
    J -->|"是"| K["跳过"]
    J -->|"否"| L["加入结果集"]

    L --> M["跨阶段去重"]
    K --> M

    M --> N["同 span 不同 type 去重<br/>password > api_key > jwt > sensitive_key"]
    N --> O["返回最终 matches"]

    style C fill:#c8e6c9
    style F fill:#fff9c4
    style N fill:#ffccbc
```

**两阶段设计原因**：
- Phase 1（AST 扫描）：通过 Presidio 引擎扫描字符串和注释节点，利用 Presidio 内置识别器（EMAIL_ADDRESS, IP_ADDRESS, CREDIT_CARD 等）
- Phase 2（逐行直调）：直接调用各插件的 `detect()` 方法，捕获上下文相关模式（如 `password=xxx`, `DB_PASSWORD = "..."`），这些模式需要完整行上下文

### 处理器接口规范

每个处理器必须实现以下方法：

```python
class MyFileHandler:
    def __init__(self, file_path: str = ""):
        """初始化处理器"""

    def load(self) -> bool:
        """加载文件，返回是否成功"""

    def scan(self, scanner_engine) -> List[SensitiveMatch]:
        """扫描文件，返回敏感信息列表"""

    def redact(self, scanner_engine, strategy: RedactionStrategy) -> str:
        """脱敏文件内容，返回脱敏后文本"""

    def save(self, output_path: str, content: str = None) -> bool:
        """保存处理后的文件"""

    def process(self, file_path, scanner_engine, strategy, output_dir) -> Tuple[Optional[Path], dict]:
        """一站式处理：加载 -> 扫描 -> 脱敏 -> 保存"""
```

### 自定义处理器创建流程

```mermaid
flowchart TD
    A["确定文件格式"] --> B["创建 Handler 类"]
    B --> C["实现 load()"]
    C --> D["实现 scan()"]
    D --> E["实现 redact()"]
    E --> F["实现 save()"]
    F --> G["实现 process()"]

    G --> H["注册到 file_dispatcher"]
    H --> I["FILE_TYPE_MAP 添加扩展名映射"]
    I --> J["_get_handler_class() 添加 import 分支"]

    J --> K{"需要 tree-sitter？"}
    K -->|"是（代码文件）"| L["参考 CodeHandler<br/>两阶段扫描"]
    K -->|"否（结构化文件）"| M["参考 config_handler<br/>解析 + 逐值扫描"]
    K -->|"否（纯文本）"| N["参考 PlainTextHandler<br/>直接 scan_text"]

    style L fill:#e8f5e9
    style M fill:#e3f2fd
    style N fill:#fff3e0
```

### 示例：XML 处理器

```python
# handlers/xml_handler.py
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import List, Tuple, Optional

from scanner.engine import ScannerEngine
from scanner.models import SensitiveMatch, RedactionStrategy


class XMLHandler:
    """XML 文件处理器"""

    def __init__(self, file_path: str = ""):
        self.file_path = Path(file_path) if file_path else Path()
        self._tree = None
        self._root = None
        self._source = ""

    def load(self) -> bool:
        try:
            with open(self.file_path, 'r', encoding='utf-8') as f:
                self._source = f.read()
            self._tree = ET.parse(str(self.file_path))
            self._root = self._tree.getroot()
            return True
        except Exception as e:
            print(f"加载 XML 失败: {e}")
            return False

    def scan(self, scanner_engine: ScannerEngine) -> List[SensitiveMatch]:
        if not self._root and not self.load():
            return []
        all_matches = []
        offset = 0

        def scan_element(element):
            nonlocal all_matches, offset
            text = element.text or ""
            if text.strip():
                matches = scanner_engine.scan_text(text, offset=offset)
                all_matches.extend(matches)
                offset += len(text)
            for child in element:
                scan_element(child)
            tail = element.tail or ""
            if tail.strip():
                matches = scanner_engine.scan_text(tail, offset=offset)
                all_matches.extend(matches)
                offset += len(tail)

        scan_element(self._root)
        return all_matches

    def redact(self, scanner_engine: ScannerEngine,
               strategy: RedactionStrategy = RedactionStrategy.MASK) -> str:
        if not self._source and not self.load():
            return ""
        redacted, _ = scanner_engine.redact_text(self._source, strategy=strategy)
        return redacted

    def save(self, output_path: str, content: str = None) -> bool:
        try:
            out = Path(output_path)
            out.parent.mkdir(parents=True, exist_ok=True)
            with open(out, 'w', encoding='utf-8') as f:
                f.write(content if content else self._source)
            return True
        except Exception as e:
            print(f"保存 XML 失败: {e}")
            return False

    def process(self, file_path, scanner_engine, strategy, output_dir):
        self.file_path = Path(file_path)
        if not self.load():
            return None, {'file': str(self.file_path), 'matches': [], 'error': '加载失败'}
        matches = self.scan(scanner_engine)
        strat = RedactionStrategy(strategy) if isinstance(strategy, str) else strategy
        redacted = self.redact(scanner_engine, strategy=strat)
        output_path = Path(output_dir) / f"{self.file_path.stem}_redacted{self.file_path.suffix}"
        self.save(str(output_path), redacted)
        return output_path, {
            'file': str(self.file_path),
            'matches': [_m2d(m) for m in matches],
            'redacted_file': str(output_path),
        }


def _m2d(m):
    return {'type': m.type, 'value': m.value, 'start': m.start,
            'end': m.end, 'confidence': m.confidence}
```

### 注册处理器

在 `file_dispatcher.py` 中添加映射：

```python
# file_dispatcher.py 的 FILE_TYPE_MAP 中添加
FILE_TYPE_MAP = {
    # ... 现有映射 ...
    '.xml': ('xml', 'XMLHandler'),
}

# _get_handler_class() 中添加分支
elif category == 'xml':
    from handlers.xml_handler import XMLHandler
    hmap = {'XMLHandler': XMLHandler}
```

---

## 3. 脱敏策略扩展

### 3.1 当前可用策略

```python
# scanner/models.py
class RedactionStrategy(Enum):
    MASK = "mask"        # 遮掩：保留首尾字符 (138****1234)
    FULL = "full"        # 全星：全部替换为星号 (****)
    PARTIAL = "partial"  # 部分：保留首尾2字符 (张**34)
    HASH = "hash"        # 哈希：SHA256 前16位 (a1b2c3d4...)
    REPLACE = "replace"  # 替换：类型标签 ([phone_REDACTED])
```

### 3.2 添加新策略

**步骤 1**：在 `scanner/models.py` 中扩展枚举

```python
class RedactionStrategy(Enum):
    # 现有策略
    MASK = "mask"
    FULL = "full"
    PARTIAL = "partial"
    HASH = "hash"
    REPLACE = "replace"
    # 新增策略
    FUZZY = "fuzzy"     # 模糊化：首字 + 星号
```

**步骤 2**：在 `scanner/presidio_engine.py` 的 `_apply()` 方法中添加处理逻辑

```python
def _apply(self, original: str, value: str, strategy: RedactionStrategy,
           match_type: str) -> str:
    # ... 现有逻辑 ...

    elif strategy == RedactionStrategy.FUZZY:
        if len(original) <= 1:
            return '*'
        return original[0] + '*' * (len(original) - 1)

    return '*' * len(original)
```

### 如何添加新策略

```mermaid
flowchart LR
    A["models.py<br/>添加枚举值"] --> B["presidio_engine.py<br/>_apply() 添加逻辑"]
    B --> C["code_handler.py<br/>_apply_strategy() 同步添加"]
    C --> D["office_handler.py<br/>_mask_value() 同步添加"]
    D --> E["cli.py<br/>REDACTION_STRATEGIES 列表添加"]
    E --> F["完成，可使用新策略"]

    style A fill:#ffcdd2
    style B fill:#ffcdd2
    style C fill:#fff9c4
    style D fill:#fff9c4
    style E fill:#c8e6c9
```

**注意**：脱敏逻辑存在于三处（`presidio_engine._apply`、`code_handler._apply_strategy`、`office_handler._mask_value`），新增策略需同步更新。

### 3.3 按类型应用不同策略

```python
STRATEGY_MAPPING = {
    'password': RedactionStrategy.FULL,      # 密码全星
    'phone': RedactionStrategy.MASK,         # 手机号遮掩
    'id_card': RedactionStrategy.PARTIAL,    # 身份证部分
    'email': RedactionStrategy.PARTIAL,      # 邮箱部分
    'api_key': RedactionStrategy.HASH,       # API 密钥哈希
    'sensitive_key': RedactionStrategy.REPLACE,  # 敏感键替换
}

def get_strategy_for_type(match_type: str) -> RedactionStrategy:
    return STRATEGY_MAPPING.get(match_type, RedactionStrategy.MASK)
```

---

## 4. NLP 能力增强（Presidio 集成）

### 插件加载与注册流程

```mermaid
sequenceDiagram
    participant CLI as cli.py
    participant PE as PresidioScannerEngine
    participant PL as PluginLoader
    participant Dir as plugins/
    participant Reg as RecognizerRegistry
    participant PER as PluginEntityRecognizer
    participant AE as AnalyzerEngine

    CLI->>PE: create_default_engine()
    PE->>PE: __init__()
    PE->>PL: PluginLoader("plugins/")

    CLI->>PE: load_plugins()
    PE->>PL: load_all()
    PL->>Dir: discover() 扫描 *.py
    Dir-->>PL: [phone, id_card, sensitive_key, ...]

    loop 对每个插件模块
        PL->>Dir: import_module(name)
        PL->>PL: 查找 DetectorPlugin 子类
        PL->>PL: instance = PluginClass()
        PL-->>PE: _plugins[name] = instance
    end

    PE->>Reg: RecognizerRegistry()
    PE->>Reg: load_predefined_recognizers(["en"])
    Note over Reg: 加载 EMAIL_ADDRESS,<br/>IP_ADDRESS, CREDIT_CARD 等

    loop 对每个自定义插件
        PE->>PER: PluginEntityRecognizer(plugin)
        Note over PER: 包装为 EntityRecognizer<br/>调用 plugin.detect()
        PE->>Reg: add_recognizer(PER)
    end

    PE->>AE: AnalyzerEngine(registry=Reg)
    Note over AE: 整合 Presidio 内置<br/>+ 自定义识别器
    AE-->>PE: 引擎就绪
```

### 4.1 Presidio 内置识别器与自定义插件的协作

`scan_text()` 方法统一调度两类识别器：

```python
def scan_text(self, text: str, offset: int = 0) -> List[SensitiveMatch]:
    # 1. 收集启用的插件类型
    enabled_types = [p.meta.type for p in self.enabled_plugins]
    # 2. 合并 Presidio 内置类型
    all_entities = list(set(enabled_types + self.BUILTIN_ENTITIES))
    # 3. Presidio 统一分析
    results = self._analyzer.analyze(text=text, language="en", entities=all_entities)
    # 4. 过滤低置信度 (< 0.3) 并映射类型
    # 5. 去重（优先级感知）
    return self._deduplicate(matches)
```

**类型映射**（Presidio 实体 -> 项目类型）：

| Presidio 实体 | 映射后类型 |
|--------------|-----------|
| `PHONE_NUMBER` | `phone` |
| `EMAIL_ADDRESS` | `email` |
| `IP_ADDRESS` | `ip_address` |
| `PERSON` | `person` |
| `LOCATION` | `location` |
| `CREDIT_CARD` | `credit_card` |
| `US_SSN` | `ssn` |
| 自定义插件类型 | 保持原样（如 `id_card`, `jwt`） |

### 4.2 添加 Presidio 自定义 Recognizer

如果需要不经过 `DetectorPlugin` 体系，直接添加 Presidio 原生识别器：

```python
# 在 PresidioScannerEngine.load_plugins() 中添加
from presidio_analyzer import EntityRecognizer, RecognizerResult

class CustomNLPRecognizer(EntityRecognizer):
    def __init__(self):
        super().__init__(
            supported_entities=["CUSTOM_ENTITY"],
            name="Custom NLP Recognizer",
            supported_language="en",
        )

    def analyze(self, text, entities, nlp_artifacts):
        results = []
        # 自定义 NLP 分析逻辑
        return results

# 注册
registry.add_recognizer(CustomNLPRecognizer())
```

### 4.3 中文 NLP 模型集成

```bash
pip install spacy
python -m spacy download zh_core_web_sm
```

```python
# scanner/chinese_nlp.py
import spacy
from typing import List
from scanner.models import SensitiveMatch

class ChineseNLPRecognizer:
    """中文实体识别器"""

    def __init__(self):
        try:
            self._nlp = spacy.load("zh_core_web_sm")
            self._loaded = True
        except OSError:
            print("中文 NLP 模型未安装，运行: python -m spacy download zh_core_web_sm")
            self._loaded = False

    def scan(self, text: str, offset: int = 0) -> List[SensitiveMatch]:
        if not self._loaded:
            return []
        doc = self._nlp(text)
        type_mapping = {
            'PERSON': 'person',
            'ORG': 'organization',
            'GPE': 'location',
        }
        matches = []
        for ent in doc.ents:
            if ent.label_ in type_mapping:
                matches.append(SensitiveMatch(
                    type=type_mapping[ent.label_],
                    value=ent.text,
                    start=ent.start_char + offset,
                    end=ent.end_char + offset,
                    confidence=0.8,
                ))
        return matches
```

---

## 5. CI/CD 集成

### 5.1 pre-commit 钩子

```yaml
# .pre-commit-config.yaml
repos:
  - repo: local
    hooks:
      - id: sec-doc-scan
        name: 敏感信息扫描
        entry: python main.py scan --verbose
        language: system
        files: \.(py|js|ts|json|yaml|yml|env|txt|toml|ini|cfg)$
```

### 5.2 GitHub Actions

```yaml
# .github/workflows/security-scan.yml
name: Security Scan

on:
  pull_request:
    branches: [ main, develop ]

jobs:
  sec-doc-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: '3.11'

      - name: Install dependencies
        run: |
          pip install -r requirements.txt

      - name: Run security scan
        run: |
          python main.py scan . --report-format json --verbose

      - name: Upload report
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: security-scan-report
          path: report.json
```

### 5.3 Git 增量扫描

```python
# scanner/git_scanner.py
import subprocess
from pathlib import Path
from typing import List

class GitIncrementalScanner:
    """只扫描 Git 变更的文件"""

    def __init__(self, repo_path: str = "."):
        self.repo_path = Path(repo_path).resolve()

    def get_changed_files(self, base_branch: str = "main") -> List[str]:
        try:
            result = subprocess.run(
                ["git", "diff", "--name-only", f"{base_branch}...HEAD"],
                cwd=self.repo_path, capture_output=True, text=True, check=True,
            )
            return [f for f in result.stdout.strip().split('\n') if f]
        except subprocess.CalledProcessError:
            return []

    def get_staged_files(self) -> List[str]:
        try:
            result = subprocess.run(
                ["git", "diff", "--cached", "--name-only"],
                cwd=self.repo_path, capture_output=True, text=True, check=True,
            )
            return [f for f in result.stdout.strip().split('\n') if f]
        except subprocess.CalledProcessError:
            return []
```

---

## 6. 性能优化

### 6.1 CodeHandler 两阶段扫描的性能考量

CodeHandler 的两阶段扫描在保证覆盖率的同时，通过以下方式避免重复检测：

- **Phase 1**（AST 扫描）：仅扫描字符串和注释节点，减少无效扫描范围
- **Phase 2**（逐行直调）：使用 `existing` 集合进行 O(1) 去重检查，避免重复匹配
- **最终去重**：同 span 不同 type 时，按 `password > api_key > jwt > sensitive_key` 优先级保留

```python
# Phase 2 中的去重逻辑
existing = {(m.start, m.end, m.type) for m in matches}
for plugin in scanner_engine.enabled_plugins:
    for m in plugin.detect(line, offset=line_start):
        if (m.start, m.end, m.type) not in existing:
            matches.append(m)
            existing.add((m.start, m.end, m.type))
```

### 6.2 去重算法优化

`_deduplicate()` 方法使用优先级感知去重：

```python
# 优先级规则（priority 越小越优先）：
# id_card=5 > sensitive_key=8 > phone=10 > bank_card=20
# > api_key=30 > password=35 > jwt=40 > url=45

# 当两个匹配重叠且同类型时：
# 1. 置信度高的优先
# 2. 置信度相同时，priority 小的优先

# 当两个匹配重叠但不同类型，且一个包含另一个时：
# 保留两者（如 IP 嵌入 URL，email 嵌入连接字符串）
```

### 6.3 插件选择性启用

```python
engine = create_default_engine()
# 仅启用特定插件
engine.enable_only(['phone', 'id_card', 'api_key'])
# 或禁用特定插件
engine.disable_plugin('url')
```

### 6.4 并行处理

```python
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path

def scan_directory_parallel(directory: str, max_workers: int = 4):
    files = [f for f in Path(directory).rglob('*') if f.is_file() and is_supported(f)]

    def scan_one(fp):
        engine = create_default_engine()
        return process_file(fp, engine, 'mask', 'output/')

    with ProcessPoolExecutor(max_workers=max_workers) as executor:
        futures = {executor.submit(scan_one, f): f for f in files}
        for future in as_completed(futures):
            try:
                result = future.result()
            except Exception as e:
                print(f"Error: {e}")
```

### 6.5 Handler 缓存

`file_dispatcher.py` 已内置 Handler 类缓存，避免重复 import：

```python
_handler_cache = {}

def _get_handler_class(category: str, class_name: str):
    cache_key = f"{category}.{class_name}"
    if cache_key in _handler_cache:
        return _handler_cache[cache_key]
    # ... import and cache ...
```

---

## 完整插件模板

```python
# plugins/my_plugin.py
import re
from scanner.plugin_interface import DetectorPlugin, rule
from scanner.models import SensitiveMatch

@rule(
    name="my_detector",           # 插件唯一名称
    type="custom_type",           # 敏感信息类型标识
    description="我的自定义检测器",  # 插件描述
    priority=50,                  # 优先级（越小越高）
    version="1.0",                # 版本号
)
class MyCustomPlugin(DetectorPlugin):
    """插件文档说明"""

    # ===== 方式1: 简单正则列表 =====
    _patterns = [
        re.compile(r'YOUR_PATTERN'),
        (re.compile(r'HIGH_CONF_PATTERN'), 0.9),
        (re.compile(r'key\s*[:=]\s*(\w+)'), True),
    ]

    # ===== 方式2: 校验逻辑 =====
    def _validate(self, value: str) -> bool:
        return True  # 返回 True 保留，False 过滤

    # ===== 方式3: 排除误报 =====
    _exclude = {'test_value', 'example', 'placeholder'}

    # ===== 方式4: 完全自定义检测 =====
    # def detect(self, text: str, offset: int = 0) -> list:
    #     matches = []
    #     # 自定义检测逻辑
    #     return matches

    # ===== 方式5: 动态构建 =====
    # def __init__(self):
    #     super().__init__()
    #     self._patterns = [...]
```

---

## 总结

| 扩展类型 | 复杂度 | 涉及文件 | 适用场景 |
|---------|-------|---------|---------|
| 插件（仅正则） | 低 | `plugins/xxx.py` | 简单模式匹配 |
| 插件（带 `_validate`） | 中 | `plugins/xxx.py` | 需要校验和验证 |
| 插件（自定义 `detect()`） | 高 | `plugins/xxx.py` | 多模式、捕获组 |
| 文件处理器 | 中 | `handlers/xxx.py` + `file_dispatcher.py` | 新增文件格式 |
| 脱敏策略 | 低 | `models.py` + 多处 `_apply` | 自定义脱敏方式 |
| NLP 增强 | 高 | `scanner/presidio_engine.py` | 提升检测准确率 |

**快速开始**：

1. 创建最简正则插件（1.1 节），保存到 `plugins/` 目录
2. 需要验证时添加 `_validate()`（1.2 节）
3. 需要上下文相关匹配时重写 `detect()`（1.4 节）
4. 处理新文件格式时添加 Handler（第 2 节）
5. 性能问题参考优化方案（第 6 节）

**问题排查**：

- 插件未加载？检查文件是否在 `plugins/` 目录下，类是否继承 `DetectorPlugin`，`@rule` 的 `name` 是否非空
- 检测不准确？调整正则表达式、添加 `_validate()` 或增大优先级（priority 值越小越优先）
- 处理器报错？确保文件格式正确且依赖已安装（tree-sitter 对应语言包、python-docx、openpyxl 等）
- 脱敏策略未生效？检查 `presidio_engine._apply()`、`code_handler._apply_strategy()`、`office_handler._mask_value()` 三处是否同步
