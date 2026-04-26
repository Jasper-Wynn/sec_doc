# SecDoc 能力扩展指南

本指南详细介绍如何通过插件、处理器、策略等方式扩展 sec_doc 项目的敏感信息检测与脱敏能力。

---

## 1. 插件扩展 (新增敏感信息检测器)

插件是 sec_doc 的核心扩展机制，用于检测特定类型的敏感信息（如手机号、身份证、API密钥等）。

### 1.1 最简插件 - 只有正则表达式

**最简单的插件只需定义 `@rule` 装饰器和 `_patterns` 属性。**

#### 完整示例：检测中文姓名

```python
# plugins/chinese_name.py
import re
from scanner.plugin_interface import DetectorPlugin, rule

@rule(
    name="chinese_name",
    type="person",
    description="检测中文姓名",
    priority=12,
)
class ChineseNamePlugin(DetectorPlugin):
    """检测2-4个连续的汉字作为中文姓名"""
    _patterns = [
        re.compile(r'[\u4e00-\u9fa5]{2,4}')
    ]
```

**使用方式**：
1. 将上述代码保存为 `plugins/chinese_name.py`
2. 重启应用，插件会自动加载
3. 扫描文本时，所有匹配的中文姓名都会被检测为 `person` 类型

**工作原理**：
- `@rule` 装饰器配置插件的元数据（名称、类型、描述、优先级）
- `_patterns` 是一个正则表达式列表，所有匹配项置信度为 1.0
- `DetectorPlugin` 基类自动实现 `detect()` 方法，遍历所有模式进行匹配

---

### 1.2 带 `_validate` 的插件

**当正则表达式匹配后需要额外验证时，实现 `_validate()` 方法。**

#### 示例：中国身份证号检测

```python
# plugins/id_card.py
import re
from scanner.plugin_interface import DetectorPlugin, rule

@rule(
    name="id_card",
    type="id_card",
    description="中国18位身份证号（含校验码验证）",
    priority=5,
)
class IDCardPlugin(DetectorPlugin):
    _patterns = [re.compile(r'(?<!\d)(\d{17}[\dXx])(?!\d)')]

    _WEIGHTS = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
    _CHECK = '10X98765432'

    def _validate(self, value: str) -> bool:
        """验证18位身份证号的校验码"""
        s = value.upper()
        if len(s) != 18 or not s[:17].isdigit() or s[17] not in '0123456789X':
            return False
        # 校验码验证
        total = sum(int(s[i]) * self._WEIGHTS[i] for i in range(17))
        return self._CHECK[total % 11] == s[17]
```

**工作流程**：
1. 正则表达式匹配到 18 位数字（最后一位可以是 X）
2. 对每个匹配结果调用 `_validate(value)` 进行校验
3. 只保留 `_validate()` 返回 `True` 的匹配项

**常见验证场景**：
- 校验和计算（身份证、银行卡、统一社会信用代码）
- 日期有效性检查
- 格式约束验证（如邮箱域名白名单）

---

### 1.3 带 `_exclude` 的插件

**使用 `_exclude` 列表排除常见的误报模式。**

#### 示例：密码检测（排除测试密码）

```python
# plugins/password.py
import re
from scanner.plugin_interface import DetectorPlugin, rule

@rule(
    name="password",
    type="password",
    description="密码字段值检测",
    priority=15,
)
class PasswordPlugin(DetectorPlugin):
    _patterns = [
        re.compile(r'(?i)password\s*[:=]\s*["\']?([^\s\'"<>;]{6,})')
    ]

    # 排除常见的测试/示例密码
    _exclude = {
        'password', 'password123', '123456', '12345678',
        'admin', 'test', 'example', 'qwerty', 'secret',
        'your_password', 'yourpassword', 'changeme',
    }
```

**工作原理**：
- 正则匹配后，检查匹配值（忽略引号和大小写）是否在 `_exclude` 集合中
- 集合中的值会被自动过滤，不会作为检测结果

---

### 1.4 自定义 `detect()` 的插件

**对于复杂的检测逻辑，可以完全重写 `detect()` 方法。**

#### 示例：API 密钥检测（多模式 + 捕获组）

```python
# plugins/api_key.py
import re
from scanner.plugin_interface import DetectorPlugin, rule
from scanner.models import SensitiveMatch

@rule(
    name="api_key",
    type="api_key",
    description="API密钥：GitHub、AWS、Stripe、Slack、通用格式",
    priority=30,
)
class APIKeyPlugin(DetectorPlugin):
    _patterns = [
        # GitHub Personal Access Token
        (re.compile(r'ghp_[a-zA-Z0-9]{36}'), 1.0),
        # GitHub OAuth Token
        (re.compile(r'gho_[a-zA-Z0-9]{36}'), 1.0),
        # Stripe API Key
        (re.compile(r'(?:pk|sk|tk)_(?:live|test)_[a-zA-Z0-9]{24,}'), 1.0),
        # Slack Bot Token
        (re.compile(r'xox[pbar]-[0-9]{12}-[0-9]{12}-[0-9]{12}-[a-z0-9]{32}'), 1.0),
        # SendGrid API Key
        (re.compile(r'SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}'), 1.0),
        # AWS Access Key ID
        (re.compile(r'AKIA[A-Z0-9]{16}'), 0.95),
        # 通用 API Key 配置（使用捕获组提取密钥值）
        (re.compile(r'(?i)(?:api[_-]?key|apikey)\s*[:=]\s*["\']?([a-zA-Z0-9_\-]{20,})'), 0.7),
        # 通用 Secret 配置
        (re.compile(r'(?i)secret\s*[:=]\s*["\']?([a-zA-Z0-9_\-]{20,})'), 0.6),
    ]

    def detect(self, text: str, offset: int = 0) -> list:
        """自定义检测：支持捕获组提取密钥值"""
        matches = []
        for entry in self._patterns:
            pat, conf = entry if isinstance(entry, tuple) else (entry, 1.0)
            for m in pat.finditer(text):
                # 优先使用捕获组1，否则使用整个匹配
                v = m.group(1) if m.lastindex and m.group(1) else m.group()
                s = (m.start(1) if m.lastindex else m.start()) + offset
                e = (m.end(1) if m.lastindex else m.end()) + offset
                matches.append(SensitiveMatch(
                    type=self.meta.type,
                    value=v,
                    start=s,
                    end=e,
                    confidence=conf
                ))
        return matches
```

**关键技巧**：
- 使用 `(pattern, confidence)` 元组为每个模式设置不同的置信度
- 在正则中使用 `(...)` 捕获组，只提取组内内容作为敏感值
- 自定义 `detect()` 方法完全控制匹配逻辑

---

### 1.5 带 `__init__` 动态设置的插件

**在初始化时动态构建 `_patterns`，适合需要根据配置生成模式的情况。**

#### 示例：敏感配置键检测

```python
# plugins/sensitive_key.py
import re
from scanner.plugin_interface import DetectorPlugin, rule

@rule(
    name="sensitive_key",
    type="other",
    description="敏感配置键的值（password=, token=, secret= 等）",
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
        # 动态构建正则模式
        key_group = '|'.join(re.escape(k) for k in self._SENSITIVE_KEYS)
        self._patterns = [
            # shell/env 格式: key=value
            (re.compile(rf'(?i)(?:^|(?<=\s))({key_group})\s*(?:=|:)\s*["\']?([^\s\'"<>;,\{{\]]{{4,100}})', re.MULTILINE), True),
            # JSON 格式: "key": "value"
            (re.compile(rf'(?i)["\']({key_group})["\']\s*:\s*["\']([^"\']{{4,100}})["\']'), True),
        ]

    def detect(self, text: str, offset: int = 0) -> list:
        """提取敏感键对应的值（不是键本身）"""
        from scanner.models import SensitiveMatch
        matches = []
        for entry in self._patterns:
            pat, _ = entry if isinstance(entry, tuple) else (entry, False)
            for m in pat.finditer(text):
                key = m.group(1)  # 键名
                value = m.group(2)  # 值（这是我们想要脱敏的）
                vs, ve = m.start(2), m.end(2)
                matches.append(SensitiveMatch(
                    type=self.meta.type,
                    value=value,
                    start=vs + offset,
                    end=ve + offset,
                    confidence=0.9,
                    metadata={"key": key, "reason": "sensitive_key"}
                ))
        return matches
```

---

### 1.6 `_patterns` 格式详解

`_patterns` 支持多种格式，以满足不同场景需求：

```python
class ExamplePlugin(DetectorPlugin):
    # 格式1: 简单正则列表 - 所有匹配置信度为 1.0
    _patterns = [
        re.compile(r'\d{11}'),
        re.compile(r'[a-z]+'),
    ]

    # 格式2: (正则, 置信度) 元组 - 自定义置信度
    _patterns = [
        (re.compile(r'ghp_[a-zA-Z0-9]{36}'), 1.0),   # 高置信度
        (re.compile(r'[a-zA-Z0-9]{32}'), 0.5),       # 低置信度
    ]

    # 格式3: (正则, 使用捕获组1) 元组 - 只提取组1内容
    _patterns = [
        (re.compile(r'password\s*=\s*["\']?([^"\'\s]+)'), True),
    ]

    # 格式4: 混合使用
    _patterns = [
        re.compile(r'\d{11}'),                          # 简单格式
        (re.compile(r'AKIA[A-Z0-9]{16}'), 0.95),       # 带置信度
        (re.compile(r'key\s*[:=]\s*(\w+)'), True),     # 带捕获组
    ]
```

**格式对比**：

| 格式 | 用途 | 示例 |
|------|------|------|
| `re.compile(...)` | 固定 1.0 置信度，匹配整个正则 | `re.compile(r'1[3-9]\d{9}')` |
| `(re.compile(...), float)` | 自定义置信度 | `(re.compile(r'\w{32}'), 0.5)` |
| `(re.compile(...), True)` | 提取捕获组1作为敏感值 | `(re.compile(r'pwd=(\w+)'), True)` |

---

### 1.7 完整插件模板

```python
# plugins/my_plugin.py
import re
from scanner.plugin_interface import DetectorPlugin, rule
from scanner.models import SensitiveMatch

@rule(
    name="my_detector",           # 插件唯一名称
    type="custom",                # 敏感信息类型标识
    description="我的自定义检测器",  # 插件描述
    priority=50,                  # 优先级（越小越高）
    version="1.0",                # 版本号
)
class MyCustomPlugin(DetectorPlugin):
    """插件文档说明"""

    # ===== 方式1: 使用 _patterns（推荐） =====
    _patterns = [
        # 简单正则
        re.compile(r'YOUR_PATTERN_HERE'),
        # 带置信度
        (re.compile(r'HIGH_CONF_PATTERN'), 0.9),
        # 带捕获组
        (re.compile(r'key\s*[:=]\s*(\w+)'), True),
    ]

    # ===== 方式2: 添加校验逻辑 =====
    def _validate(self, value: str) -> bool:
        """对正则匹配的结果进行额外验证"""
        # 示例：验证校验和
        # 示例：验证日期有效性
        # 示例：验证格式约束
        return True  # 返回 True 保留，False 过滤

    # ===== 方式3: 排除常见误报 =====
    _exclude = {
        'test_value', 'example', 'placeholder',
    }

    # ===== 方式4: 完全自定义检测逻辑 =====
    def detect(self, text: str, offset: int = 0) -> list:
        """完全自定义的检测逻辑"""
        matches = []
        # ... 你的检测逻辑 ...
        # 返回 SensitiveMatch 对象列表
        return matches

    # ===== 方式5: 初始化时动态构建 =====
    def __init__(self):
        super().__init__()
        # 根据配置动态设置 _patterns
        # ...
```

---

## 2. 文件处理器扩展 (新增文件格式)

处理器负责特定文件格式的加载、扫描、脱敏和保存。

### 2.1 处理器接口规范

每个处理器必须实现以下方法：

```python
from pathlib import Path
from typing import List, Tuple, Optional
from scanner.models import SensitiveMatch, RedactionStrategy

class MyFileHandler:
    def __init__(self, file_path: str = ""):
        """初始化处理器"""
        self.file_path = Path(file_path) if file_path else Path()

    def load(self) -> bool:
        """加载文件，返回是否成功"""
        raise NotImplementedError

    def scan(self, scanner_engine) -> List[SensitiveMatch]:
        """扫描文件，返回敏感信息列表"""
        raise NotImplementedError

    def redact(self, scanner_engine, strategy: RedactionStrategy) -> int:
        """脱敏文件，返回脱敏数量"""
        raise NotImplementedError

    def save(self, output_path: str) -> bool:
        """保存处理后的文件，返回是否成功"""
        raise NotImplementedError

    def process(self, file_path, scanner_engine, strategy, output_dir) -> Tuple[Optional[Path], dict]:
        """一站式处理：加载 → 扫描 → 脱敏 → 保存"""
        # 通常不需要重写，基类实现已足够
        raise NotImplementedError
```

---

### 2.2 示例：PDF 处理器

```python
# handlers/pdf_handler.py
from pathlib import Path
from typing import List, Tuple, Optional
import hashlib

from scanner.models import SensitiveMatch, RedactionStrategy


class PDFHandler:
    """PDF 文件处理器（使用 PyMuPDF/fitz）"""

    def __init__(self, file_path: str = ""):
        self.file_path = Path(file_path) if file_path else Path()
        self._doc = None

    def load(self) -> bool:
        """加载 PDF 文件"""
        try:
            import fitz  # PyMuPDF
            self._doc = fitz.open(str(self.file_path))
            return True
        except ImportError:
            print("请安装 PyMuPDF: pip install pymupdf")
            return False
        except Exception as e:
            print(f"加载 PDF 失败: {e}")
            return False

    def scan(self, scanner_engine) -> List[SensitiveMatch]:
        """扫描 PDF 中的所有文本"""
        if not self._doc and not self.load():
            return []

        all_matches = []
        offset = 0

        for page_num, page in enumerate(self._doc):
            text = page.get_text()
            if text:
                matches = scanner_engine.scan_text(text, offset=offset)
                all_matches.extend(matches)
                offset += len(text)

        return all_matches

    def redact(self, scanner_engine, strategy: RedactionStrategy = RedactionStrategy.MASK) -> int:
        """脱敏 PDF 中的敏感信息（使用红色遮罩）"""
        if not self._doc and not self.load():
            return 0

        count = 0

        for page_num, page in enumerate(self._doc):
            text = page.get_text()
            if not text:
                continue

            matches = scanner_engine.scan_text(text)
            if not matches:
                continue

            for match in matches:
                # 查找匹配文本在页面中的位置
                # 注意：这是简化实现，实际需要更精确的文本定位
                text_instances = page.search_for(match.value)
                for inst in text_instances:
                    # 绘制红色矩形遮罩
                    page.draw_rect(inst, color=(1, 0, 0), fill=(1, 0, 0))
                    count += 1

        return count

    def save(self, output_path: str) -> bool:
        """保存脱敏后的 PDF"""
        try:
            out = Path(output_path)
            out.parent.mkdir(parents=True, exist_ok=True)
            self._doc.save(str(out))
            return True
        except Exception as e:
            print(f"保存 PDF 失败: {e}")
            return False

    def process(self, file_path, scanner_engine, strategy, output_dir) -> Tuple[Optional[Path], dict]:
        """一站式处理 PDF"""
        self.file_path = Path(file_path)
        if not self.load():
            return None, {'file': str(self.file_path), 'matches': [], 'error': '加载失败'}

        matches = self.scan(scanner_engine)
        strat = RedactionStrategy(strategy) if isinstance(strategy, str) else strategy
        self.redact(scanner_engine, strategy=strat)

        output_path = Path(output_dir) / f"{self.file_path.stem}_redacted{self.file_path.suffix}"
        self.save(str(output_path))

        return output_path, {
            'file': str(self.file_path),
            'matches': [self._match_to_dict(m) for m in matches],
            'redacted_file': str(output_path),
        }

    @staticmethod
    def _match_to_dict(m: SensitiveMatch) -> dict:
        return {
            'type': m.type,
            'value': m.value,
            'start': m.start,
            'end': m.end,
            'confidence': m.confidence,
        }
```

**安装依赖**：
```bash
pip install pymupdf
```

---

### 2.3 示例：XML 处理器

```python
# handlers/xml_handler.py
from pathlib import Path
from typing import List, Tuple, Optional
import hashlib

from scanner.models import SensitiveMatch, RedactionStrategy


class XMLHandler:
    """XML 文件处理器"""

    def __init__(self, file_path: str = ""):
        self.file_path = Path(file_path) if file_path else Path()
        self._tree = None
        self._root = None

    def load(self) -> bool:
        """加载 XML 文件"""
        try:
            import xml.etree.ElementTree as ET
            self._tree = ET.parse(str(self.file_path))
            self._root = self._tree.getroot()
            return True
        except Exception as e:
            print(f"加载 XML 失败: {e}")
            return False

    def scan(self, scanner_engine) -> List[SensitiveMatch]:
        """递归扫描所有元素的文本内容"""
        if not self._root and not self.load():
            return []

        all_matches = []
        offset = 0

        def scan_element(element, current_offset):
            nonlocal all_matches, offset
            text = element.text or ""
            if text.strip():
                matches = scanner_engine.scan_text(text, offset=current_offset)
                all_matches.extend(matches)
                current_offset += len(text)
            # 扫描子元素
            for child in element:
                current_offset = scan_element(child, current_offset)
            # 扫描尾部文本
            tail = element.tail or ""
            if tail.strip():
                matches = scanner_engine.scan_text(tail, offset=current_offset)
                all_matches.extend(matches)
                current_offset += len(tail)
            return current_offset

        scan_element(self._root, 0)
        return all_matches

    def redact(self, scanner_engine, strategy: RedactionStrategy = RedactionStrategy.MASK) -> int:
        """脱敏 XML 中的敏感信息"""
        if not self._root and not self.load():
            return 0

        count = 0

        def redact_element(element):
            nonlocal count
            if element.text and element.text.strip():
                matches = scanner_engine.scan_text(element.text)
                if matches:
                    new_text = element.text
                    for m in reversed(matches):
                        replacement = self._mask_value(new_text[m.start:m.end], strategy, m.type)
                        new_text = new_text[:m.start] + replacement + new_text[m.end:]
                    element.text = new_text
                    count += len(matches)

            for child in element:
                redact_element(child)

        redact_element(self._root)
        return count

    @staticmethod
    def _mask_value(value: str, strategy: RedactionStrategy, match_type: str = "other") -> str:
        """脱敏值"""
        if strategy == RedactionStrategy.FULL:
            return '*' * len(value)
        elif strategy == RedactionStrategy.MASK:
            if len(value) <= 4:
                return '*' * len(value)
            s = min(3, len(value) // 3)
            e = min(4, len(value) // 3)
            return value[:s] + '*' * (len(value) - s - e) + value[-e:]
        elif strategy == RedactionStrategy.HASH:
            h = hashlib.sha256(value.encode()).hexdigest()[:16]
            return f"[{h}]"
        else:
            return f"[{match_type}_REDACTED]"

    def save(self, output_path: str) -> bool:
        """保存脱敏后的 XML"""
        try:
            out = Path(output_path)
            out.parent.mkdir(parents=True, exist_ok=True)
            import xml.etree.ElementTree as ET
            ET.ElementTree(self._root).write(str(output_path), encoding='utf-8', xml_declaration=True)
            return True
        except Exception as e:
            print(f"保存 XML 失败: {e}")
            return False

    def process(self, file_path, scanner_engine, strategy, output_dir) -> Tuple[Optional[Path], dict]:
        """一站式处理 XML"""
        self.file_path = Path(file_path)
        if not self.load():
            return None, {'file': str(self.file_path), 'matches': [], 'error': '加载失败'}

        matches = self.scan(scanner_engine)
        strat = RedactionStrategy(strategy) if isinstance(strategy, str) else strategy
        self.redact(scanner_engine, strategy=strat)

        output_path = Path(output_dir) / f"{self.file_path.stem}_redacted{self.file_path.suffix}"
        self.save(str(output_path))

        return output_path, {
            'file': str(self.file_path),
            'matches': [{'type': m.type, 'value': m.value, 'start': m.start, 'end': m.end} for m in matches],
            'redacted_file': str(output_path),
        }
```

---

### 2.4 注册处理器到 file_dispatcher

**将新处理器注册到文件类型映射表：**

```python
# file_dispatcher.py

FILE_TYPE_MAP = {
    # ... 现有映射 ...

    # 新增 PDF 处理器
    '.pdf': ('pdf', 'PDFHandler'),

    # 新增 XML 处理器
    '.xml': ('xml', 'XMLHandler'),
}
```

**同时更新 `_get_handler_class` 函数：**

```python
def _get_handler_class(category: str, class_name: str):
    # ... 现有代码 ...

    elif category == 'pdf':
        from handlers.pdf_handler import PDFHandler
        hmap = {'PDFHandler': PDFHandler}
    elif category == 'xml':
        from handlers.xml_handler import XMLHandler
        hmap = {'XMLHandler': XMLHandler}
    # ... 其他分支 ...
```

---

## 3. 脱敏策略扩展

脱敏策略定义了如何替换检测到的敏感信息。

### 3.1 当前可用策略

```python
# scanner/models.py
class RedactionStrategy(Enum):
    MASK = "mask"      # 遮掩：保留部分字符 (138****1234)
    FULL = "full"      # 全星：全部替换为星号 (****)
    PARTIAL = "partial"  # 部分：保留首尾 (张**三)
    HASH = "hash"      # 哈希：替换为哈希值 ([a1b2c3d4...])
    REPLACE = "replace"  # 替换：替换为类型标签 ([phone_REDACTED])
```

### 3.2 添加自定义策略

```python
# scanner/models.py
class RedactionStrategy(Enum):
    # ... 现有策略 ...

    # 新增策略
    CUSTOM = "custom"     # 自定义替换逻辑
    FUZZY = "fuzzy"       # 模糊化：保留首字母和长度 (张**)
```

```python
# scanner/presidio_engine.py
def _apply(self, original: str, value: str, strategy: RedactionStrategy,
           match_type: str) -> str:
    # ... 现有逻辑 ...

    elif strategy == RedactionStrategy.CUSTOM:
        # 自定义逻辑：例如保留第一个字符和长度
        if len(original) <= 2:
            return '*'
        return original[0] + '*' * (len(original) - 2) + str(len(original))

    elif strategy == RedactionStrategy.FUZZY:
        # 模糊化：首字 + 星号
        if len(original) <= 1:
            return '*'
        return original[0] + '*' * (len(original) - 1)

    return '*' * len(original)
```

### 3.3 按类型应用不同策略

```python
# 使用不同策略处理不同类型
STRATEGY_MAPPING = {
    'password': RedactionStrategy.FULL,      # 密码全星
    'phone': RedactionStrategy.MASK,         # 手机号遮掩
    'id_card': RedactionStrategy.PARTIAL,    # 身份证部分
    'email': RedactionStrategy.PARTIAL,      # 邮箱部分
    'api_key': RedactionStrategy.HASH,       # API密钥哈希
}

def get_strategy_for_type(match_type: str) -> RedactionStrategy:
    return STRATEGY_MAPPING.get(match_type, RedactionStrategy.MASK)

# 使用示例
for match in matches:
    strategy = get_strategy_for_type(match.type)
    redacted_text = engine.redact_text(text, matches=[match], strategy=strategy)
```

---

## 4. NLP 能力增强

### 4.1 添加中文 NLP 模型

```bash
# 安装中文 spaCy 模型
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

        matches = []
        doc = self._nlp(text)

        for ent in doc.ents:
            # 映射 spaCy 实体类型到我们的类型
            type_mapping = {
                'PERSON': 'person',
                'ORG': 'organization',
                'GPE': 'location',  # 地缘政治实体（国家、城市等）
                'LOC': 'location',
            }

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

### 4.2 Presidio 自定义 Recognizer

```python
# scanner/custom_recognizer.py
from presidio_analyzer import EntityRecognizer, RecognizerResult
from typing import List, Optional

class MyCustomRecognizer(EntityRecognizer):
    """Presidio 原生自定义识别器"""

    def __init__(self):
        super().__init__(
            supported_entity="CUSTOM_TYPE",
            name="My Custom Recognizer",
            supported_language="zh",
        )

    def analyze(self, text: str, entities: List[str], nlp_artifacts=None) -> List[RecognizerResult]:
        """分析文本，返回识别结果"""
        results = []

        # 你的自定义逻辑
        if self._is_custom_match(text):
            results.append(RecognizerResult(
                entity_type="CUSTOM_TYPE",
                start=0,
                end=len(text),
                score=0.9,
            ))

        return results

    def _is_custom_match(self, text: str) -> bool:
        """自定义匹配逻辑"""
        # 实现你的检测逻辑
        return False

# 注册到 Presidio 引擎
# scanner/presidio_engine.py
def load_plugins(self) -> 'PresidioScannerEngine':
    # ... 现有代码 ...

    # 注册自定义识别器
    from scanner.custom_recognizer import MyCustomRecognizer
    registry.add_recognizer(MyCustomRecognizer())

    # ...
```

### 4.3 Transformer 模型集成

```bash
# 安装 Presidio 的 transformers 支持
pip install presidio-analyzer[transformers]
```

```python
# scanner/transformer_nlp.py
from presidio_analyzer import AnalyzerEngine, RecognizerRegistry
from presidio_analyzer.nlp_engine import NlpEngine, NlpEngineProvider

# 创建支持 Transformer 的 NLP 引擎
configuration = {
    "nlp_engine_name": "spacy",
    "models": [
        {"lang_code": "zh", "model_name": "zh_core_web_sm"},
    ],
}

def create_transformer_engine():
    """创建支持 Transformer 的分析引擎"""
    registry = RecognizerRegistry()
    registry.load_predefined_recognizers(languages=["zh"])

    # 使用 NLP 引擎提供者
    provider = NlpEngineProvider(nlp_configuration=configuration)
    nlp_engine = provider.create_engine()

    engine = AnalyzerEngine(
        registry=registry,
        nlp_engine=nlp_engine,
    )

    return engine
```

---

## 5. 报告扩展

### 5.1 添加 HTML 报告格式

```python
# report_generator.py (扩展现有模块)

def generate_html_report(scan_results: List[dict], output_path: str):
    """生成 HTML 格式的报告"""
    html = f"""
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>敏感信息扫描报告</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; }}
        table {{ border-collapse: collapse; width: 100%; }}
        th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
        th {{ background-color: #4CAF50; color: white; }}
        tr:nth-child(even) {{ background-color: #f2f2f2; }}
        .summary {{ background-color: #e7f3ff; padding: 15px; margin-bottom: 20px; }}
    </style>
</head>
<body>
    <h1>敏感信息扫描报告</h1>
    <div class="summary">
        <h2>扫描摘要</h2>
        <p>扫描文件数: {len(scan_results)}</p>
        <p>总发现敏感信息: {sum(len(r.get('matches', [])) for r in scan_results)}</p>
    </div>
    <h2>详细结果</h2>
    <table>
        <tr>
            <th>文件</th>
            <th>类型</th>
            <th>敏感值</th>
            <th>位置</th>
            <th>置信度</th>
        </tr>
"""

    for result in scan_results:
        file_path = result.get('file', '未知')
        for match in result.get('matches', []):
            html += f"""
        <tr>
            <td>{file_path}</td>
            <td>{match.get('type', '')}</td>
            <td>{match.get('value', '')}</td>
            <td>{match.get('start', '')}-{match.get('end', '')}</td>
            <td>{match.get('confidence', 0):.2f}</td>
        </tr>
"""

    html += """
    </table>
</body>
</html>
"""

    with open(output_path, 'w', encoding='utf-8') as f:
        f.write(html)

    print(f"HTML 报告已保存到: {output_path}")
```

### 5.2 集成到 CI/CD

**pre-commit hook 配置**：

```bash
# .pre-commit-config.yaml
repos:
  - repo: local
    hooks:
      - id: sec-doc-scan
        name: 敏感信息扫描
        entry: python -m sec_doc.cli scan --fail-on-findings
        language: system
        files: \.(py|js|ts|json|yaml|yml|env|txt|md)$
```

**GitHub Actions 配置**：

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
      - uses: actions/checkout@v3

      - name: Set up Python
        uses: actions/setup-python@v4
        with:
          python-version: '3.9'

      - name: Install dependencies
        run: |
          pip install -r requirements.txt

      - name: Run security scan
        run: |
          python -m sec_doc.cli scan . --output report.json --format json

      - name: Upload report
        if: always()
        uses: actions/upload-artifact@v3
        with:
          name: security-scan-report
          path: report.json
```

---

## 6. 性能优化方向

### 6.1 大文件流式处理

```python
# scanner/streaming_scanner.py
from typing import Iterator
import mmap

class StreamingScanner:
    """大文件流式扫描器"""

    CHUNK_SIZE = 1024 * 1024  # 1MB

    def scan_file_streaming(self, file_path: str, scanner_engine) -> List:
        """流式扫描大文件"""
        all_matches = []
        offset = 0

        with open(file_path, 'r', encoding='utf-8') as f:
            while True:
                chunk = f.read(self.CHUNK_SIZE)
                if not chunk:
                    break

                matches = scanner_engine.scan_text(chunk, offset=offset)
                all_matches.extend(matches)
                offset += len(chunk)

        return all_matches

    def scan_file_mmap(self, file_path: str, scanner_engine) -> List:
        """使用内存映射扫描大文件"""
        all_matches = []

        with open(file_path, 'r', encoding='utf-8') as f:
            with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                text = mm.read().decode('utf-8')
                all_matches = scanner_engine.scan_text(text)

        return all_matches
```

### 6.2 并行处理目录

```python
# scanner/parallel_scanner.py
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path
from typing import List

def scan_single_file(args):
    """扫描单个文件（用于并行处理）"""
    file_path, scanner_config = args
    # 创建独立的扫描器实例
    from scanner.presidio_engine import create_default_engine
    engine = create_default_engine()
    from file_dispatcher import process_file
    return process_file(file_path, engine, scanner_config['strategy'], scanner_config['output_dir'])

class ParallelDirectoryScanner:
    """并行目录扫描器"""

    def __init__(self, max_workers: int = 4):
        self.max_workers = max_workers

    def scan_directory(self, directory: str, scanner_config: dict) -> List:
        """并行扫描目录"""
        dir_path = Path(directory)
        files = list(dir_path.rglob('*'))
        files = [f for f in files if f.is_file()]

        # 准备参数
        tasks = [(str(f), scanner_config) for f in files]

        results = []
        with ProcessPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {executor.submit(scan_single_file, task): task[0] for task in tasks}

            for future in as_completed(futures):
                file_path = futures[future]
                try:
                    result = future.result()
                    results.append(result)
                except Exception as e:
                    print(f"扫描 {file_path} 时出错: {e}")

        return results
```

### 6.3 增量扫描（Git 集成）

```python
# scanner/git_scanner.py
import subprocess
from pathlib import Path
from typing import List

class GitIncrementalScanner:
    """Git 增量扫描器：只扫描变更的文件"""

    def __init__(self, repo_path: str = "."):
        self.repo_path = Path(repo_path).resolve()

    def get_changed_files(self, base_branch: str = "main") -> List[str]:
        """获取相对于 base_branch 的变更文件"""
        try:
            # 获取差异文件列表
            result = subprocess.run(
                ["git", "diff", "--name-only", f"{base_branch}...HEAD"],
                cwd=self.repo_path,
                capture_output=True,
                text=True,
                check=True,
            )
            changed_files = result.stdout.strip().split('\n')
            return [f for f in changed_files if f]
        except subprocess.CalledProcessError:
            print("无法获取 Git 差异，扫描所有文件")
            return []

    def get_staged_files(self) -> List[str]:
        """获取暂存区的文件"""
        try:
            result = subprocess.run(
                ["git", "diff", "--cached", "--name-only"],
                cwd=self.repo_path,
                capture_output=True,
                text=True,
                check=True,
            )
            staged_files = result.stdout.strip().split('\n')
            return [f for f in staged_files if f]
        except subprocess.CalledProcessError:
            return []

# 使用示例
def incremental_scan(repo_path: str, base_branch: str):
    scanner = GitIncrementalScanner(repo_path)
    changed_files = scanner.get_changed_files(base_branch)

    print(f"扫描 {len(changed_files)} 个变更文件...")
    for file_path in changed_files:
        full_path = Path(repo_path) / file_path
        if full_path.exists():
            # 执行扫描
            print(f"扫描: {file_path}")
            # ... 调用 scan_file ...
```

---

## 总结

本指南涵盖了 sec_doc 项目的主要扩展点：

| 扩展类型 | 复杂度 | 适用场景 |
|---------|-------|---------|
| 插件（仅正则） | 低 | 简单模式匹配 |
| 插件（带校验） | 中 | 需要验证的检测 |
| 插件（自定义） | 高 | 复杂检测逻辑 |
| 文件处理器 | 中 | 新增文件格式支持 |
| 脱敏策略 | 低 | 自定义脱敏方式 |
| NLP 增强 | 高 | 提升检测准确率 |
| 报告扩展 | 低 | 自定义输出格式 |
| 性能优化 | 高 | 大规模数据处理 |

**快速开始**：

1. 从最简单的正则插件开始（1.1 节）
2. 需要验证时添加 `_validate()`（1.2 节）
3. 处理新文件格式时添加处理器（2.2 节）
4. 性能问题参考优化方案（第 6 节）

**问题排查**：

- 插件未加载？检查文件是否在 `plugins/` 目录下
- 检测不准确？调整正则表达式或添加 `_validate()`
- 处理器报错？确保文件格式正确且依赖已安装
