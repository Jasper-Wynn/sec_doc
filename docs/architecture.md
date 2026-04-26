# SecDoc 技术架构文档

## 目录

1. [系统总览](#1-系统总览)
2. [核心架构分层](#2-核心架构分层)
3. [Presidio 集成架构](#3-presidio-集成架构)
4. [插件系统详解](#4-插件系统详解)
5. [文件处理器架构](#5-文件处理器架构)
6. [数据流](#6-数据流)
7. [脱敏策略](#7-脱敏策略)
8. [关键设计决策](#8-关键设计决策)

---

## 1. 系统总览

### 1.1 整体架构

```
┌─────────────────────────────────────────────────────────────────┐
│                        CLI 层 (cli.py)                          │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────────────┐  │
│  │   scan 命令   │  │  redact 命令 │  │   插件管理命令        │  │
│  └──────┬───────┘  └──────┬───────┘  └──────────┬───────────┘  │
└─────────┼──────────────────┼─────────────────────┼──────────────┘
          │                  │                     │
          ▼                  ▼                     ▼
┌─────────────────────────────────────────────────────────────────┐
│                   调度层 (file_dispatcher.py)                    │
│  ┌─────────────────────────────────────────────────────────┐   │
│  │  get_handler() → 根据文件扩展名选择处理器                │   │
│  │  process_file() → 执行扫描和脱敏流程                    │   │
│  └─────────────────────────────────────────────────────────┘   │
└─────────┬───────────────────────────────────────────────────────┘
          │
    ┌─────┴─────┬──────────────┬──────────────┐
    ▼           ▼              ▼              ▼
┌─────────┐ ┌─────────┐ ┌────────────┐ ┌─────────────┐
│ Office  │ │  Code   │ │   Config   │ │ Plain Text  │
│ Handler │ │ Handler │ │  Handler   │ │  Handler    │
└────┬────┘ └────┬────┘ └─────┬──────┘ └──────┬──────┘
     │            │             │                │
     └────────────┴─────────────┴────────────────┘
                          │
                          ▼
┌─────────────────────────────────────────────────────────────────┐
│               引擎层 (scanner/presidio_engine.py)               │
│  ┌─────────────────────────────────────────────────────────┐  │
│  │  PresidioScannerEngine                                   │  │
│  │  ┌──────────────────┐      ┌──────────────────┐        │  │
│  │  │ AnalyzerEngine   │◄────►│ PluginRecognizer │        │  │
│  │  │ (Presidio 核心)  │      │    Bridge        │        │  │
│  │  └──────────────────┘      └────────┬─────────┘        │  │
│  │                                      │                   │  │
│  │  ┌──────────────────────────────────▼──────────────┐  │  │
│  │  │  PluginLoader ← 扫描 plugins/ 目录              │  │  │
│  │  └─────────────────────────────────────────────────┘  │  │
│  └─────────────────────────────────────────────────────────┘  │
└───────────────┬─────────────────────────────────────────────────┘
                │
                ▼
┌─────────────────────────────────────────────────────────────────┐
│                    插件层 (plugins/)                            │
│  ┌─────────┐ ┌─────────┐ ┌─────────┐ ┌─────────┐ ┌─────────┐  │
│  │ phone.py│ │email.py │ │id_card  │ │bank_card│ │api_key  │  │
│  │@rule    │ │@rule    │ │  .py    │ │  .py    │ │  .py    │  │
│  └─────────┘ └─────────┘ └─────────┘ └─────────┘ └─────────┘  │
└─────────────────────────────────────────────────────────────────┘
                │
                ▼
┌─────────────────────────────────────────────────────────────────┐
│              模型层 (scanner/models.py)                         │
│  SensitiveMatch │ ScanResult │ RedactionStrategy │ PluginMeta  │
└─────────────────────────────────────────────────────────────────┘
```

### 1.2 设计理念

1. **插件驱动 (Plugin-Driven)**: 所有敏感信息检测逻辑由插件定义，核心框架不硬编码任何检测规则
2. **策略模式 (Strategy Pattern)**: 不同文件类型使用不同的处理策略，但共享统一的接口
3. **零配置扩展 (Zero-Config Extension)**: 新增检测类型只需添加 `plugins/` 下的文件，无需修改核心代码
4. **NLP 增强检测**: 结合 Presidio 的 spaCy NLP 能力，支持人名、地名等实体的智能识别

---

## 2. 核心架构分层

### 2.1 CLI 层 (`cli.py` + `main.py`)

**职责**: 提供命令行接口，处理用户输入和输出展示

```python
# 核心命令
cli()
├── scan  # 扫描模式（dry run），仅报告不修改
└── redact  # 脱敏模式，生成脱敏后的文件
```

**关键组件**:

- **Click 框架**: 用于构建命令行界面
- **Rich 库**: 提供美观的终端输出、进度条、表格展示
- **文件收集**: `_collect_files()` 支持递归目录遍历和模式排除

**流程**:

```
用户输入 → 参数解析 → 文件收集 → 引擎初始化 → 逐文件处理 → 报告生成
```

### 2.2 调度层 (`file_dispatcher.py`)

**职责**: 根据文件类型选择并分发到对应的处理器

**核心映射**:

```python
FILE_TYPE_MAP = {
    '.docx': ('office', 'DocxHandler'),
    '.xlsx': ('office', 'XlsxHandler'),
    '.py': ('code', 'CodeHandler'),
    '.json': ('config', 'JsonHandler'),
    '.txt': ('plain', 'PlainTextHandler'),
    # ... 更多扩展名
}
```

**关键函数**:

- `get_handler(file_path)`: 根据文件扩展名返回处理器实例
- `process_file(file_path, engine, strategy, output_dir)`: 统一的处理入口

**处理器加载缓存**: 使用 `_handler_cache` 避免重复导入模块

### 2.3 处理层 (`handlers/`)

所有处理器实现统一接口:

```python
class Handler:
    def load(self) -> bool:  # 加载文件

        def scan(self, engine) -> List[SensitiveMatch]:  # 扫描敏感信息

        def redact(self, engine, strategy) -> int:  # 执行脱敏

        def save(self, output_path) -> bool:  # 保存结果

        def process(self, ...) -> Tuple[Path, dict]:  # 完整流程
```

### 2.4 引擎层 (`scanner/presidio_engine.py`)

**PresidioScannerEngine** 是扫描的核心引擎:

- 管理插件加载和生命周期
- 将自定义插件桥接到 Presidio 识别器
- 提供 `scan_text()` 和 `redact_text()` 统一接口
- 处理结果去重和置信度过滤

### 2.5 插件层 (`plugins/`)

插件目录结构:

```
plugins/
├── __init__.py
├── phone.py         # 手机号检测
├── email.py         # 邮箱检测
├── id_card.py       # 身份证检测
├── bank_card.py     # 银行卡检测
├── api_key.py       # API Key 检测
├── password.py      # 密码检测
└── ...
```

每个插件是一个独立的 Python 文件，包含一个或多个 `DetectorPlugin` 子类。

---

## 3. Presidio 集成架构

### 3.1 架构图

```
┌─────────────────────────────────────────────────────────────────┐
│                      PresidioScannerEngine                      │
├─────────────────────────────────────────────────────────────────┤
│                                                                   │
│  ┌───────────────────────────────────────────────────────────┐ │
│  │  AnalyzerEngine (Presidio 核心)                           │ │
│  │  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐    │ │
│  │  │ spaCy NLP    │  │ 内置识别器   │  │ 自定义识别器 │    │ │
│  │  │ (PERSON,     │  │ (PHONE,      │  │ (我们的插件) │    │ │
│  │  │  LOCATION)   │  │  EMAIL, ...) │  │              │    │ │
│  │  └──────────────┘  └──────────────┘  └──────┬───────┘    │ │
│  └───────────────────────────────────────────────┼───────────┘ │
│                                                    │             │
│  ┌───────────────────────────────────────────────▼───────────┐ │
│  │  PluginRecognizerBridge (适配器模式)                     │ │
│  │  - 将 DetectorPlugin 转换为 Presidio PatternRecognizer   │ │
│  │  - 桥接 _validate 钩子                                   │ │
│  └──────────────────────────────────────────────────────────┘ │
│                                                    │             │
│  ┌───────────────────────────────────────────────▼───────────┐ │
│  │  DetectorPlugin (自定义插件基类)                        │ │
│  │  - @rule 装饰器配置元数据                                │ │
│  │  - _patterns 定义检测模式                               │ │
│  │  - _validate 自定义验证逻辑                             │ │
│  └──────────────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────────┘
```

### 3.2 PluginRecognizerBridge 工作原理

`PluginRecognizerBridge` 是连接我们插件系统和 Presidio 的桥梁：

```python
class PluginRecognizerBridge(PatternRecognizer):
    def __init__(self, plugin: DetectorPlugin):
        # 1. 从插件的 _patterns 构建 Presidio Pattern 对象
        presidio_patterns = []
        for i, entry in enumerate(plugin._patterns):
            pat_obj, strength = self._extract_pattern(entry)
            presidio_patterns.append(Pattern(
                name=f"{plugin.meta.name}_pattern_{i}",
                regex=pat_obj.pattern,
                score=strength,
            ))

        # 2. 创建 Presidio 兼容的识别器
        super().__init__(
            supported_entity=plugin.meta.type,
            name=plugin.meta.name,
            patterns=presidio_patterns,
        )
        self._plugin = plugin

    def validate_result(self, pattern_text):
        # 3. 桥接插件的 _validate 钩子到 Presidio 验证流程
        if hasattr(self._plugin, '_validate'):
            return self._plugin._validate(pattern_text)
        return True
```

**关键点**:

1. **模式转换**: 将 Python `re.Pattern` 转换为 Presidio 的 `Pattern` 对象
2. **验证钩子**: 将插件的 `_validate` 方法暴露给 Presidio 的验证流程
3. **实体类型**: `plugin.meta.type` 作为 Presidio 的 `supported_entity`

### 3.3 注册流程

```python
def load_plugins(self):
    # 1. 加载所有自定义插件
    self._plugins = self._loader.load_all()

    # 2. 创建 Presidio 注册表
    registry = RecognizerRegistry()
    registry.load_predefined_recognizers(languages=["en"])

    # 3. 将每个插件注册为 Presidio 识别器
    for plugin in self._plugins.values():
        recognizer = PluginRecognizerBridge(plugin)
        registry.add_recognizer(recognizer)

    # 4. 创建分析引擎
    self._analyzer = AnalyzerEngine(registry=registry)
```

### 3.4 NLP 能力集成

通过 Presidio，我们免费获得 spaCy 的 NLP 能力：

| Presidio 实体   | 我们的映射       | 说明           |
|---------------|-------------|--------------|
| PERSON        | person      | 人名识别         |
| LOCATION      | location    | 地名识别         |
| PHONE_NUMBER  | phone       | 电话号码（补充我们规则） |
| EMAIL_ADDRESS | email       | 邮箱地址（补充我们规则） |
| CREDIT_CARD   | credit_card | 信用卡号         |
| US_SSN        | ssn         | 美国社会安全号      |

**扫描时的实体合并**:

```python
all_entities = list(set(enabled_types + [
    "PHONE_NUMBER", "EMAIL_ADDRESS", "IP_ADDRESS",
    "PERSON", "LOCATION", "CREDIT_CARD", "US_SSN",
    "URL", "DATE_TIME",
]))
```

### 3.5 置信度评分与去重

```python
def scan_text(self, text: str, offset: int = 0):
    results = self._analyzer.analyze(text, language="en", entities=all_entities)

    matches = []
    for r in results:
        # 置信度过滤
        if r.score < 0.3:
            continue

        match_type = self._map_type(r.entity_type)
        matches.append(SensitiveMatch(
            type=match_type,
            value=text[r.start:r.end],
            start=r.start + offset,
            end=r.end + offset,
            confidence=r.score,
        ))

    return self._deduplicate(matches)
```

**去重算法** (基于位置和置信度):

```python
def _deduplicate(self, matches):
    matches.sort(key=lambda m: (m.start, -m.confidence))
    result = []
    for m in matches:
        dup = False
        for i, ex in enumerate(result):
            if m.overlaps_with(ex):  # 位置重叠
                if m.confidence > ex.confidence:  # 高置信度优先
                    result[i] = m
                dup = True
                break
        if not dup:
            result.append(m)
    return result
```

---

## 4. 插件系统详解

### 4.1 @rule 装饰器机制

`@rule` 装饰器允许在类级别声明插件元数据：

```python
@rule(
    name="id_card",  # 插件唯一标识
    type="id_card",  # 匹配类型字符串
    description="Chinese 18-digit ID card with checksum validation",
    priority=5,  # 去重优先级（越小越优先）
    version="1.0",  # 可选版本号
)
class IDCardPlugin(DetectorPlugin):
    _patterns = [re.compile(r'(?<!\d)(\d{17}[\dXx])(?!\d)')]
```

**实现原理**:

```python
def rule(**kwargs):
    def decorator(cls):
        cls._rule_meta = kwargs  # 将元数据附加到类属性
        return cls

    return decorator
```

### 4.2 DetectorPlugin 基类

```python
class DetectorPlugin:
    meta: PluginMeta  # 插件元数据
    _patterns: list = []  # 检测模式列表
    _rule_meta: dict = {}  # @rule 设置的元数据

    def __init__(self):
        # 从 _rule_meta 构建 PluginMeta
        meta_kwargs = getattr(self.__class__, '_rule_meta', {})
        self.meta = PluginMeta(
            name=meta_kwargs.get('name', 'unknown'),
            type=meta_kwargs.get('type', 'unknown'),
            description=meta_kwargs.get('description', ''),
            version=meta_kwargs.get('version', '1.0'),
            priority=meta_kwargs.get('priority', 50),
        )

    def detect(self, text: str, offset: int = 0) -> List[SensitiveMatch]:
        """默认检测循环 - 子类通常不需要重写"""
        # ... 内置检测逻辑
```

### 4.3 内置 detect() 循环

基类提供了一个开箱即用的 `detect()` 方法：

```python
def detect(self, text: str, offset: int = 0) -> List[SensitiveMatch]:
    matches = []
    for entry in self._patterns:
        # 1. 解析模式条目
        pat, confidence, use_group = self._parse_entry(entry)

        # 2. 查找所有匹配
        for m in pat.finditer(text):
            # 3. 提取值（支持捕获组）
            if use_group and m.lastindex and m.group(1):
                value = m.group(1)
                s, e = m.start(1) + offset, m.end(1) + offset
            else:
                value = m.group()
                s, e = m.start() + offset, m.end() + offset

            # 4. 运行 _validate 钩子
            if hasattr(self, '_validate') and not self._validate(value):
                continue

            # 5. 检查排除列表
            if value in self._exclude:
                continue

            matches.append(SensitiveMatch(
                type=self.meta.type,
                value=value,
                start=s, end=e,
                confidence=confidence,
            ))
    return matches
```

### 4.4 _patterns 格式

`_patterns` 支持三种格式：

```python
# 格式 1: 纯正则，默认置信度 1.0
_patterns = [re.compile(r'\d+')]

# 格式 2: (正则, 置信度) 元组
_patterns = [
    (re.compile(r'1[3-9]\d{9}'), 0.9),  # 高置信度
    (re.compile(r'\d{11}'), 0.5),  # 低置信度
]

# 格式 3: (正则, use_capture_group) 元组
_patterns = [
    # 使用第一个捕获组作为检测值
    (re.compile(r'password["\s:=]+\s*([^\s,}]+)'), True),
]
```

### 4.5 _validate 钩子

`_validate()` 方法用于自定义验证逻辑：

```python
class IDCardPlugin(DetectorPlugin):
    _WEIGHTS = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
    _CHECK = '10X98765432'

    def _validate(self, value: str) -> bool:
        """验证身份证校验码"""
        s = value.upper()
        if len(s) != 18 or not s[:17].isdigit():
            return False
        # 日期范围检查
        y, m, d = int(s[6:10]), int(s[10:12]), int(s[12:14])
        if not (1900 <= y <= 2100 and 1 <= m <= 12 and 1 <= d <= 31):
            return False
        # 校验码计算
        total = sum(int(s[i]) * self._WEIGHTS[i] for i in range(17))
        return self._CHECK[total % 11] == s[17]
```

### 4.6 PluginLoader 动态发现

```python
class PluginLoader:
    def discover(self) -> List[str]:
        """扫描 plugins/ 目录，返回所有插件文件名"""
        if not self.plugins_dir.exists():
            return []
        return sorted(
            f.stem for f in self.plugins_dir.glob("*.py")
            if f.stem != "__init__" and not f.stem.startswith("_")
        )

    def load_plugin(self, module_name: str) -> Optional[DetectorPlugin]:
        """动态导入并实例化插件"""
        mod = importlib.import_module(module_name)

        for attr_name in dir(mod):
            obj = getattr(mod, attr_name)
            if (inspect.isclass(obj)
                    and issubclass(obj, DetectorPlugin)
                    and obj is not DetectorPlugin):
                instance = obj()
                if instance.meta.name and instance.meta.name != 'unknown':
                    self._plugins[instance.meta.name] = instance
                    return instance
        return None
```

### 4.7 插件优先级与去重

```python
@dataclass
class PluginMeta:
    name: str
    type: str
    description: str
    version: str = "1.0"
    priority: int = 50  # 数值越小，优先级越高
    enabled: bool = True
```

**去重时的优先级处理**:

```python
# 在 PresidioScannerEngine._deduplicate() 中
matches.sort(key=lambda m: (m.start, -m.confidence))

# 当位置重叠时，保留高置信度的结果
if m.overlaps_with(ex):
    if m.confidence > ex.confidence:
        result[i] = m  # 替换为高置信度结果
```

---

## 5. 文件处理器架构

### 5.1 Office 文档处理器

#### DOCX 处理器

**核心挑战**: DOCX 中的文本被分割为多个 "run"（具有相同样式的文本片段），脱敏时需要保持原始样式。

**解决方案**: run-spanning 算法

```python
def _redact_paragraph(self, para, matches, strategy, para_offset):
    # 1. 记录每个 run 的位置
    runs_info = []
    pos = 0
    for run in para.runs:
        runs_info.append((run, pos, pos + len(run.text)))
        pos += len(run.text)

    # 2. 重建完整段落文本
    full_text = ''.join(r.text for r in para.runs)

    # 3. 找到所有受影响的 runs
    for match in para_matches:
        affected = []
        for i, (run, rs, re) in enumerate(runs_info):
            if not (le <= rs or ls >= re):  # 有重叠
                affected.append((i, run, rs, re))

        # 4. 应用脱敏
        if len(affected) == 1:
            # 单个 run 内脱敏
            affected[0][1].text = orig[:local_ls] + replacement + orig[local_le:]
        else:
            # 跨多个 run
            affected[0][1].text = orig[:local_ls] + replacement
            for _, mid_run, _, _ in affected[1:-1]:
                mid_run.text = ''  # 清空中间 runs
            affected[-1][1].text = last_run.text[le - lrs:]  # 保留尾部
```

**处理范围**:

- 段落 (paragraphs)
- 表格单元格
- 页眉/页脚
- 首页/奇偶页不同的页眉页脚

#### XLSX 处理器

```python
def scan(self, scanner_engine):
    for sheet in self._wb.worksheets:
        for row in sheet.iter_rows():
            for cell in row:
                if cell.value and isinstance(cell.value, str):
                    matches = scanner_engine.scan_text(cell.value)
```

#### PPTX 处理器

类似 DOCX，处理方式：

- 遍历所有幻灯片
- 遍历每个形状 (shape)
- 处理文本框中的段落
- 应用 run-spanning 算法

### 5.2 代码处理器 (tree-sitter)

**核心优势**: 利用 AST（抽象语法树）精确识别字符串和注释，避免误报。

```python
class CodeHandler:
    STRING_NODE_TYPES = {
        'string', 'string_literal', 'interpreted_string_literal',
        'raw_string_literal', 'char_literal', 'template_string',
    }
    COMMENT_NODE_TYPES = {'comment', 'line_comment', 'block_comment'}

    def _find_strings_and_comments(self, root) -> List[tuple]:
        """AST 遍历，只扫描字符串和注释节点"""
        results = []

        def walk(node):
            if node.type in self.STRING_NODE_TYPES:
                results.append((node, 'string'))
            elif node.type in self.COMMENT_NODE_TYPES:
                results.append((node, 'comment'))
            for child in node.children:
                walk(child)

        walk(root)
        return results

    def scan(self, scanner_engine):
        root = self._parse()
        if root is None:
            # tree-sitter 失败，回退到纯文本扫描
            return scanner_engine.scan_text(self._source)

        matches = []
        for node, kind in self._find_strings_and_comments(root):
            text = self._source[node.start_byte:node.end_byte]
            node_matches = scanner_engine.scan_text(text, offset=node.start_byte)
            matches.extend(node_matches)
        return matches
```

**支持的语言**:

- Python, JavaScript/JSX/TS/TSX
- Java, Go, Rust
- C/C++, Bash

### 5.3 配置文件处理器

**敏感键检测**: 配置文件处理器特殊处理敏感键（如 `password`, `secret`, `api_key`）。

```python
SENSITIVE_KEY_PATTERNS = [
    'password', 'passwd', 'pwd', 'secret', 'token', 'api_key',
    'private_key', 'credential', 'auth', 'access_key', 'db_password',
    # ...
]


def is_sensitive_key(key: str) -> bool:
    kl = key.lower().strip()
    return any(p in kl for p in SENSITIVE_KEY_PATTERNS)


def _scan_value(scanner_engine, value: str, raw_content: str, key_path: str, matches: list):
    if is_sensitive_key(key_path.split('.')[-1]):
        # 敏感键直接标记，无需进一步扫描
        pos = raw_content.find(value)
        if pos >= 0:
            matches.append(SensitiveMatch(
                type="other",
                value=value,
                start=pos,
                end=pos + len(value),
                confidence=0.9,
                metadata={"key": key_path, "reason": "sensitive_key"}
            ))
    else:
        # 非敏感键，正常扫描值内容
        found = scanner_engine.scan_text(value)
        # ...
```

**支持的格式**:

- JSON: 使用 `json` 模块 + `OrderedDict` 保持顺序
- YAML: 使用 `yaml.safe_load()`
- TOML: 使用 `toml` 模块
- INI: 使用 `configparser`
- ENV: 自定义解析（支持引号）

### 5.4 纯文本处理器

```python
class PlainTextHandler:
    def scan(self, scanner_engine):
        if not self._content and not self.load():
            return []
        return scanner_engine.scan_text(self._content)

    def redact(self, scanner_engine, strategy):
        if not self._content and not self.load():
            return ""
        redacted, _ = scanner_engine.redact_text(self._content, strategy=strategy)
        return redacted
```

支持的扩展名: `.txt`, `.md`, `.log`, `.csv`

---

## 6. 数据流

### 6.1 完整数据流图

```
┌─────────────┐
│ 输入文件    │
└──────┬──────┘
       │
       ▼
┌─────────────────────────────────────────────────────────────┐
│  file_dispatcher.get_handler()                              │
│  根据 .docx/.py/.json/.txt 等扩展名选择处理器              │
└──────┬──────────────────────────────────────────────────────┘
       │
       ▼
┌─────────────────────────────────────────────────────────────┐
│  Handler.load()                                             │
│  DOCX: python-docx Document()                               │
│  XLSX: openpyxl load_workbook()                             │
│  Code: 打开源文件                                           │
│  Config: 解析为结构化数据                                   │
└──────┬──────────────────────────────────────────────────────┘
       │
       ▼
┌─────────────────────────────────────────────────────────────┐
│  Handler.scan(scanner_engine)                              │
│  提取文本内容 → scanner_engine.scan_text(text)             │
└──────┬──────────────────────────────────────────────────────┘
       │
       ▼
┌─────────────────────────────────────────────────────────────┐
│  PresidioScannerEngine.scan_text()                         │
│                                                             │
│  1. 确定要扫描的实体类型:                                   │
│     enabled_types + Presidio 内置类型                      │
│                                                             │
│  2. 调用 Presidio AnalyzerEngine.analyze():                │
│     ├─ spaCy NLP 识别 PERSON, LOCATION                     │
│     ├─ 内置规则识别 PHONE, EMAIL 等                        │
│     └─ PluginRecognizerBridge 执行自定义插件               │
│                                                             │
│  3. 置信度过滤 (score >= 0.3)                               │
│                                                             │
│  4. 去重处理 _deduplicate()                                 │
└──────┬──────────────────────────────────────────────────────┘
       │
       ▼
┌─────────────────────────────────────────────────────────────┐
│  返回 List[SensitiveMatch]                                 │
│  每个匹配包含: type, value, start, end, confidence         │
└──────┬──────────────────────────────────────────────────────┘
       │
       ├─────────────────────────────────────────────────┐
       │                                                 │
       ▼ (scan 命令)                              ▼ (redact 命令)
┌───────────────────┐                   ┌──────────────────────────┐
│  报告结果         │                   │  Handler.redact()        │
│  - 匹配数量       │                   │  - 根据策略替换敏感内容  │
│  - 按类型统计     │                   │  - 保持原始格式/样式     │
│  - 上下文预览     │                   │  - 保存脱敏文件          │
└───────────────────┘                   └──────────┬───────────────┘
                                                  │
                                                  ▼
                                    ┌──────────────────────────────┐
                                    │  生成报告                   │
                                    │  report_generator.py        │
                                    │  - JSON 或文本格式          │
                                    │  - 统计摘要                 │
                                    └──────────────────────────────┘
```

### 6.2 时序图

```
用户         CLI         Dispatcher      Handler        Engine        Presidio      插件
 │            │              │              │              │              │           │
 │ redact     │              │              │              │              │           │
 │───────────►│              │              │              │              │           │
 │            │ 收集文件      │              │              │              │           │
 │            │─────────────►│              │              │              │           │
 │            │              │ get_handler()│              │              │           │
 │            │              │─────────────►│              │              │           │
 │            │              │              │ load()       │              │           │
 │            │              │              │─────────────►│              │           │
 │            │              │              │              │ load_plugins()│          │
 │            │              │              │              │─────────────►│           │
 │            │              │              │              │              │ discover()│
 │            │              │              │              │              │──────────►│
 │            │              │              │              │ 注册识别器   │           │
 │            │              │              │              │◄─────────────│           │
 │            │              │              │ scan()       │              │           │
 │            │              │              │─────────────►│              │           │
 │            │              │              │              │ analyze()    │           │
 │            │              │              │              │─────────────►│           │
 │            │              │              │              │ NLP识别 + 模式匹配        │
 │            │              │              │              │◄─────────────│           │
 │            │              │              │◄─────────────│              │           │
 │            │              │              │              │              │           │
 │            │              │              │ redact()     │              │           │
 │            │              │              │─────────────►│              │           │
 │            │              │              │◄─────────────│              │           │
 │            │              │              │ save()       │              │           │
 │            │              │              │─────────────►│              │           │
 │            │              │◄─────────────│              │              │           │
 │            │ 生成报告      │              │              │              │           │
 │            │◄─────────────│              │              │              │           │
 │◄───────────│              │              │              │              │           │
```

---

## 7. 脱敏策略

### 7.1 策略枚举

```python
class RedactionStrategy(Enum):
    MASK = "mask"  # 默认：保留部分字符
    FULL = "full"  # 全星号
    PARTIAL = "partial"  # 保留首尾各2字符
    HASH = "hash"  # SHA256 哈希
    REPLACE = "replace"  # 替换为 [TYPE_REDACTED]
```

### 7.2 实现细节

```python
def _apply(self, original: str, value: str, strategy: RedactionStrategy,
           match_type: str) -> str:
    if strategy == RedactionStrategy.FULL:
        return '*' * len(original)

    elif strategy == RedactionStrategy.MASK:
        # 保留前 1/3 和后 1/4，中间替换为 *
        if len(original) <= 4:
            return '*' * len(original)
        s = min(3, len(original) // 3)
        e = min(4, len(original) // 3)
        return original[:s] + '*' * (len(original) - s - e) + original[-e:]

    elif strategy == RedactionStrategy.PARTIAL:
        # 保留首尾各 2 字符
        if len(original) <= 4:
            return '*' * len(original)
        return original[:2] + '*' * (len(original) - 4) + original[-2:]

    elif strategy == RedactionStrategy.HASH:
        # SHA256 哈希，取前16位
        return hashlib.sha256(value.encode()).hexdigest()[:16]

    elif strategy == RedactionStrategy.REPLACE:
        # 替换为类型标识
        return f"[{match_type}_REDACTED]"

    return '*' * len(original)
```

### 7.3 示例

| 原始值                 | MASK            | FULL              | PARTIAL    | HASH          | REPLACE            |
|---------------------|-----------------|-------------------|------------|---------------|--------------------|
| `13812345678`       | `138****5678`   | `***********`     | `13****78` | `a3f5e2b1...` | `[phone_REDACTED]` |
| `password123`       | `pas***23`      | `**********`      | `pa****23` | `ef92b778...` | `[other_REDACTED]` |
| `hello@example.com` | `hel***ple.com` | `***************` | `he***om`  | `fd4a8c21...` | `[email_REDACTED]` |

---

## 8. 关键设计决策

### 8.1 为什么 `type` 是字符串而不是枚举？

```python
@dataclass
class SensitiveMatch:
    type: str  # 不是枚举！
```

**原因**: 完全自包含的插件

1. **零扩展成本**: 新增敏感类型只需添加新插件文件，无需修改核心代码或枚举定义
2. **动态性**: 插件可以在运行时动态加载和卸载
3. **解耦**: 核心框架不需要知道有哪些类型存在

```python
# 插件开发者只需：
@rule(type="my_custom_type", ...)
class MyPlugin(DetectorPlugin):
    ...

# 无需修改 SensitiveMatch 或任何核心代码
```

### 8.2 为什么 Presidio + 自定义插件？

| 方面     | Presidio      | 自定义插件            | 结合优势      |
|--------|---------------|------------------|-----------|
| NLP 能力 | ✅ spaCy 人名、地名 | ❌                | 获得 NLP 识别 |
| 中文支持   | ❌ 弱           | ✅ 强              | 互补覆盖      |
| 校验逻辑   | ❌ 固定          | ✅ `_validate` 钩子 | 灵活验证      |
| 性能     | ⚠️ NLP 较慢     | ✅ 纯正则快           | 可选择性使用    |
| 置信度    | ✅ 内置评分        | ✅ 自定义评分          | 统一去重      |

**结论**: Presidio 提供 NLP 和基础设施，自定义插件提供中文特定模式和复杂验证逻辑。

### 8.3 为什么 @rule 装饰器？

**替代方案对比**:

| 方案            | 代码示例                                            | 优点           | 缺点        |
|---------------|-------------------------------------------------|--------------|-----------|
| 类属性           | `class PhonePlugin: name="phone"; type="phone"` | 简单           | 元数据分散，不集中 |
| __init__ 设置   | `self.meta = PluginMeta(...)`                   | 灵活           | 每次实例化都执行  |
| 元类            | `class PhonePlugin(metaclass=PluginMeta)`       | 强大           | 复杂，调试困难   |
| **@rule 装饰器** | `@rule(name="phone", type="phone")`             | **声明式，集中配置** | **无**     |

**@rule 的优势**:

1. **声明式**: 一眼看出插件配置
2. **集中**: 所有元数据在类定义处可见
3. **无侵入**: 不修改类构造逻辑
4. **可读**: 类似于其他框架的装饰器风格

```python
# 清晰的插件定义
@rule(
    name="id_card",
    type="id_card",
    description="Chinese 18-digit ID card with checksum validation",
    priority=5,
)
class IDCardPlugin(DetectorPlugin):
    _patterns = [re.compile(r'(?<!\d)(\d{17}[\dXx])(?!\d)')]

    def _validate(self, value: str) -> bool:
# 复杂的校验码计算逻辑...
```

### 8.4 为什么分离 Handler 和 Engine？

**关注点分离**:

- **Engine**: 负责文本分析和脱敏算法
- **Handler**: 负责文件格式解析和样式保持

**好处**:

1. **单一职责**: Engine 不需要知道 DOCX/PDF 的复杂性
2. **可测试**: Engine 可以用纯字符串单元测试
3. **可扩展**: 新增文件格式不影响核心扫描逻辑
4. **复用**: 同一个 Engine 可以被所有 Handler 共享

---

## 附录

### A. 目录结构

```
sec_doc/
├── main.py                 # 入口点
├── cli.py                  # CLI 实现
├── file_dispatcher.py      # 文件类型分发
├── report_generator.py     # 报告生成
├── scanner/
│   ├── models.py          # 数据模型
│   ├── engine.py          # 向后兼容包装器
│   ├── presidio_engine.py # Presidio 集成
│   └── plugin_interface.py # 插件基础设施
├── handlers/
│   ├── office_handler.py  # DOCX/XLSX/PPTX
│   ├── code_handler.py    # 源代码文件
│   ├── config_handler.py  # 配置文件
│   └── plaintext_handler.py # 纯文本
├── plugins/               # 自定义检测插件
│   ├── __init__.py
│   ├── phone.py
│   ├── email.py
│   ├── id_card.py
│   └── ...
└── docs/
    └── architecture.md    # 本文档
```

### B. 扩展开发指南

**新增文件类型支持**:

1. 在 `handlers/` 下创建新的处理器类
2. 实现 `load()`, `scan()`, `redact()`, `save()`, `process()` 方法
3. 在 `file_dispatcher.py` 的 `FILE_TYPE_MAP` 中添加扩展名映射

**新增敏感信息类型**:

1. 在 `plugins/` 下创建新文件
2. 使用 `@rule` 装饰器定义元数据
3. 继承 `DetectorPlugin`
4. 定义 `_patterns` 和可选的 `_validate` 方法

### C. 配置说明

**默认排除目录**:

```python
DEFAULT_EXCLUDE = ['.git', '__pycache__', 'node_modules', '.venv', 'venv']
```

**置信度阈值**:

```python
CONFIDENCE_THRESHOLD = 0.3  # 低于此值的结果会被过滤
```

**报告格式**:

- `json`: 机器可读的结构化数据
- `text`: 人类可读的详细报告

---

*本文档由 SecDoc 架构分析生成，最后更新: 2026-04-26*
