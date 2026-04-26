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

```mermaid
flowchart TD
    subgraph CLI["CLI 层 (cli.py)"]
        scan_cmd["scan 命令"]
        redact_cmd["redact 命令"]
    end

    subgraph Dispatcher["调度层 (file_dispatcher.py)"]
        get_handler["get_handler()"]
        process_file["process_file()"]
    end

    subgraph Handlers["处理层 (handlers/)"]
        OfficeH["DocxHandler\nXlsxHandler\nPptxHandler"]
        CodeH["CodeHandler\n(tree-sitter AST)"]
        ConfigH["JsonHandler\nYamlHandler\nTomlHandler\nIniHandler\nEnvHandler"]
        PlainH["PlainTextHandler"]
    end

    subgraph Engine["引擎层 (scanner/presidio_engine.py)"]
        PSE["PresidioScannerEngine"]
        PE["PluginEntityRecognizer"]
        AE["AnalyzerEngine\n(Presidio 核心)"]
    end

    subgraph Plugins["插件层 (plugins/)"]
        direction LR
        phone["phone\npriority=10"]
        id_card["id_card\npriority=5"]
        bank_card["bank_card\npriority=20"]
        api_key["api_key\npriority=30"]
        password["password\npriority=35"]
        sensitive_key["sensitive_key\npriority=8"]
        jwt["jwt\npriority=40"]
        url["url\npriority=45"]
    end

    subgraph Models["模型层 (scanner/models.py)"]
        SM["SensitiveMatch"]
        SS["ScanResult"]
        RS["RedactionStrategy"]
        PM["PluginMeta"]
    end

    CLI --> Dispatcher
    Dispatcher --> Handlers
    Handlers --> Engine
    Engine --> Plugins
    Engine --> AE
    Plugins --- Models
    Engine --- Models
```

### 1.2 设计理念

1. **插件驱动 (Plugin-Driven)**: 所有自定义敏感信息检测逻辑由插件定义，核心框架不硬编码任何检测规则
2. **策略模式 (Strategy Pattern)**: 不同文件类型使用不同的处理策略，但共享统一的接口
3. **零配置扩展 (Zero-Config Extension)**: 新增检测类型只需添加 `plugins/` 下的文件，无需修改核心代码
4. **NLP 增强检测**: 结合 Presidio 的 spaCy NLP 能力，支持人名、地名等实体的智能识别
5. **混合检测架构**: Presidio 内置识别器处理通用实体（邮箱、IP、信用卡等），自定义插件处理中文特有模式和上下文相关检测

---

## 2. 核心架构分层

### 2.1 CLI 层 (`cli.py` + `main.py`)

**职责**: 提供命令行接口，处理用户输入和输出展示

```python
# 核心命令
cli()
├── scan   # 扫描模式（dry run），仅报告不修改
└── redact # 脱敏模式，生成脱敏后的文件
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

```mermaid
flowchart LR
    subgraph Input["输入文件"]
        docx[".docx"]
        xlsx[".xlsx"]
        pptx[".pptx"]
        py[".py/.js/.java/..."]
        json[".json/.yaml/.toml/..."]
        txt[".txt/.md/.log/..."]
    end

    subgraph Dispatch["file_dispatcher.get_handler()"]
        FILE_TYPE_MAP["FILE_TYPE_MAP\n扩展名 → (类别, 类名)"]
    end

    subgraph HandlerMap["处理器映射"]
        DocxH["DocxHandler"]
        XlsxH["XlsxHandler"]
        PptxH["PptxHandler"]
        CodeH["CodeHandler"]
        JsonH["JsonHandler"]
        YamlH["YamlHandler"]
        TomlH["TomlHandler"]
        IniH["IniHandler"]
        EnvH["EnvHandler"]
        PlainH["PlainTextHandler"]
    end

    docx --> Dispatch
    xlsx --> Dispatch
    pptx --> Dispatch
    py --> Dispatch
    json --> Dispatch
    txt --> Dispatch

    Dispatch --> DocxH
    Dispatch --> XlsxH
    Dispatch --> PptxH
    Dispatch --> CodeH
    Dispatch --> JsonH
    Dispatch --> YamlH
    Dispatch --> TomlH
    Dispatch --> IniH
    Dispatch --> EnvH
    Dispatch --> PlainH
```

**核心映射**:

```python
FILE_TYPE_MAP = {
    '.docx': ('office', 'DocxHandler'),
    '.xlsx': ('office', 'XlsxHandler'),
    '.pptx': ('office', 'PptxHandler'),
    '.py': ('code', 'CodeHandler'),
    '.js': ('code', 'CodeHandler'), '.jsx': ('code', 'CodeHandler'),
    '.ts': ('code', 'CodeHandler'), '.tsx': ('code', 'CodeHandler'),
    '.java': ('code', 'CodeHandler'), '.go': ('code', 'CodeHandler'),
    '.rs': ('code', 'CodeHandler'),
    '.json': ('config', 'JsonHandler'),
    '.yaml': ('config', 'YamlHandler'), '.yml': ('config', 'YamlHandler'),
    '.toml': ('config', 'TomlHandler'),
    '.ini': ('config', 'IniHandler'), '.cfg': ('config', 'IniHandler'),
    '.env': ('config', 'EnvHandler'),
    '.txt': ('plain', 'PlainTextHandler'),
    '.md': ('plain', 'PlainTextHandler'),
    '.log': ('plain', 'PlainTextHandler'),
    '.csv': ('plain', 'PlainTextHandler'),
}
```

**处理器加载缓存**: 使用 `_handler_cache` 避免重复导入模块。

### 2.3 处理层 (`handlers/`)

所有处理器实现统一接口:

```python
class Handler:
    def load(self) -> bool:                                        # 加载文件
    def scan(self, engine) -> List[SensitiveMatch]:                # 扫描敏感信息
    def redact(self, engine, strategy) -> str/int:                 # 执行脱敏
    def save(self, output_path) -> bool:                           # 保存结果
    def process(self, ...) -> Tuple[Path, dict]:                   # 完整流程
```

### 2.4 引擎层 (`scanner/presidio_engine.py`)

**PresidioScannerEngine** 是扫描的核心引擎:

- 管理插件加载和生命周期
- 将自定义插件通过 `PluginEntityRecognizer` 桥接到 Presidio
- 提供 `scan_text()` 和 `redact_text()` 统一接口
- 处理结果去重（保留不同类型的包含关系）和置信度过滤

### 2.5 插件层 (`plugins/`)

插件目录结构:

```
plugins/
├── __init__.py
├── phone.py          # 手机号检测        priority=10
├── id_card.py        # 身份证检测        priority=5
├── bank_card.py      # 银行卡检测        priority=20
├── api_key.py        # API Key 检测      priority=30
├── password.py       # 密码检测          priority=35
├── jwt.py            # JWT Token 检测    priority=40
├── sensitive_key.py  # 敏感键值检测       priority=8
└── url.py            # 敏感 URL 检测     priority=45
```

每个插件是一个独立的 Python 文件，包含一个 `DetectorPlugin` 子类。

**已删除的插件** (由 Presidio 内置识别器替代):

- ~~`email.py`~~ → Presidio `EMAIL_ADDRESS` 识别器
- ~~`ip_address.py`~~ → Presidio `IP_ADDRESS` 识别器
- ~~`credit_card.py`~~ → Presidio `CREDIT_CARD` 识别器

---

## 3. Presidio 集成架构

### 3.1 架构图

```mermaid
flowchart TD
    subgraph PSE["PresidioScannerEngine"]
        subgraph AE["AnalyzerEngine (Presidio 核心)"]
            NLP["spaCy NLP"]
            BuiltIn["Presidio 内置识别器"]
            Custom["自定义识别器\n(PluginEntityRecognizer)"]
        end

        subgraph Bridge["PluginEntityRecognizer (桥接层)"]
            override["重写 analyze() 方法"]
            call_detect["调用 plugin.detect()"]
        end

        subgraph PL["PluginLoader"]
            discover["扫描 plugins/ 目录"]
            load_all["动态加载插件"]
        end
    end

    subgraph Enabled["已启用的 Presidio 内置实体"]
        EMAIL["EMAIL_ADDRESS ✅"]
        IP["IP_ADDRESS ✅"]
        PERSON["PERSON ✅"]
        LOC["LOCATION ✅"]
        CC["CREDIT_CARD ✅"]
        SSN["US_SSN ✅"]
    end

    subgraph Disabled["已禁用的 Presidio 内置实体"]
        PHONE_D["PHONE_NUMBER ❌\n(IP 误报)"]
        DATE_D["DATE_TIME ❌\n(电话/身份证误报)"]
        URL_D["URL ❌\n(噪音过多)"]
    end

    subgraph PluginList["自定义插件"]
        phone_p["phone.py"]
        id_card_p["id_card.py"]
        bank_card_p["bank_card.py"]
        api_key_p["api_key.py"]
        password_p["password.py"]
        jwt_p["jwt.py"]
        sensitive_key_p["sensitive_key.py"]
        url_p["url.py"]
    end

    NLP --> PERSON
    NLP --> LOC
    BuiltIn --> EMAIL
    BuiltIn --> IP
    BuiltIn --> CC
    BuiltIn --> SSN
    BuiltIn -.->|禁用| PHONE_D
    BuiltIn -.->|禁用| DATE_D
    BuiltIn -.->|禁用| URL_D

    Custom --> Bridge
    Bridge --> PluginList
    PL --> discover
    PL --> load_all
    load_all --> Custom
```

### 3.2 PluginEntityRecognizer 工作原理

`PluginEntityRecognizer` 继承自 Presidio 的 `EntityRecognizer`（而非 `PatternRecognizer`），直接调用插件的 `detect()` 方法:

```python
class PluginEntityRecognizer(EntityRecognizer):
    """Wraps a DetectorPlugin as a Presidio EntityRecognizer.

    Unlike PatternRecognizer, this calls plugin.detect() directly,
    preserving capture groups and custom detect() overrides.
    """

    def __init__(self, plugin: DetectorPlugin):
        self._plugin = plugin
        super().__init__(
            supported_entities=[plugin.meta.type],
            name=plugin.meta.name,
            supported_language="en",
        )

    def load(self) -> None:
        pass

    def analyze(
        self,
        text: str,
        entities: List[str],
        nlp_artifacts,
    ) -> List[RecognizerResult]:
        if self._plugin.meta.type not in entities:
            return []

        matches = self._plugin.detect(text, offset=0)

        results = []
        for m in matches:
            results.append(RecognizerResult(
                entity_type=m.type,
                start=m.start,
                end=m.end,
                score=m.confidence,
                recognition_metadata={
                    RecognizerResult.RECOGNIZER_NAME_KEY: self.name,
                    RecognizerResult.RECOGNIZER_IDENTIFIER_KEY: self.id,
                },
            ))
        return results
```

**关键设计变化**:

1. **基类选择**: 从 `PatternRecognizer` 改为 `EntityRecognizer`
   - `PatternRecognizer` 需要预先构建 `Pattern` 对象列表，将正则转换后注册
   - `EntityRecognizer` 只需重写 `analyze()` 方法，直接调用 `plugin.detect()` 即可
2. **保留完整能力**: 直接调用 `detect()` 意味着保留了:
   - 捕获组提取（`use_capture_group=True`）
   - 自定义 `detect()` 覆写（如 `APIKeyPlugin`、`SensitiveKeyPlugin`）
   - `_validate` 钩子
   - `_exclude` 排除列表
3. **实体类型**: `plugin.meta.type` 作为 Presidio 的 `supported_entity`

### 3.3 注册流程

```python
def load_plugins(self) -> 'PresidioScannerEngine':
    # 1. 加载所有自定义插件
    self._plugins = self._loader.load_all()

    # 2. 创建 Presidio 注册表
    registry = RecognizerRegistry()
    registry.load_predefined_recognizers(languages=["en"])

    # 3. 将每个插件注册为 EntityRecognizer
    for name, plugin in self._plugins.items():
        recognizer = PluginEntityRecognizer(plugin)
        registry.add_recognizer(recognizer)
        self._plugin_priorities[plugin.meta.type] = plugin.meta.priority

    # 4. 创建分析引擎
    self._analyzer = AnalyzerEngine(registry=registry)
    return self
```

### 3.4 Presidio 内置实体配置

**已启用的内置实体**:

| Presidio 实体   | 映射类型       | 说明           |
|---------------|-------------|--------------|
| EMAIL_ADDRESS | email       | 邮箱地址         |
| IP_ADDRESS    | ip_address  | IP 地址        |
| PERSON        | person      | 人名识别 (spaCy) |
| LOCATION      | location    | 地名识别 (spaCy) |
| CREDIT_CARD   | credit_card | 信用卡号         |
| US_SSN        | ssn         | 美国社会安全号      |

**已禁用的内置实体**:

| Presidio 实体  | 禁用原因                    |
|--------------|-------------------------|
| PHONE_NUMBER | 在 IP 地址上产生大量误报          |
| DATE_TIME    | 在电话号码和身份证号上产生误报        |
| URL          | 匹配过于宽泛，噪音过多；由自定义 url 插件替代 |

**扫描时的实体合并**:

```python
BUILTIN_ENTITIES = [
    "EMAIL_ADDRESS", "IP_ADDRESS",
    "PERSON", "LOCATION", "CREDIT_CARD", "US_SSN",
]

# scan_text() 中动态构建
enabled_types = [p.meta.type for p in self.enabled_plugins]
all_entities = list(set(enabled_types + self.BUILTIN_ENTITIES))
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
        priority = self._plugin_priorities.get(match_type, 50)
        metadata = {
            "source": "custom_plugin" if r.entity_type in enabled_types else "presidio_builtin",
            "priority": priority,
        }

        matches.append(SensitiveMatch(
            type=match_type,
            value=text[r.start:r.end],
            start=r.start + offset,
            end=r.end + offset,
            confidence=r.score,
            metadata=metadata,
        ))

    return self._deduplicate(matches)
```

### 3.6 去重算法

```mermaid
flowchart TD
    Start["输入: List[SensitiveMatch]"] --> Sort["按 (start, -confidence, priority) 排序"]
    Sort --> Loop["遍历每个 match m"]
    Loop --> Check{"m 与已有结果\n是否重叠?"}
    Check -->|不重叠| Append["添加到 result"]
    Check -->|重叠| TypeCheck{"类型是否不同?"}
    TypeCheck -->|不同| ContainCheck{"一个是否包含\n在另一个内部?"}
    ContainCheck -->|是| KeepBoth["保留两者\n(如 IP 在 URL 内)"]
    ContainCheck -->|否| SameType["按优先级/置信度处理"]
    TypeCheck -->|相同| Replace{"新结果更优?\n(置信度更高或\n优先级更低数值)"}
    Replace -->|是| Swap["替换已有结果"]
    Replace -->|否| Skip["跳过（保留已有）"]
    SameType --> Replace
    Append --> Next
    KeepBoth --> Next
    Swap --> Next
    Skip --> Next
    Next{"还有更多 match?"}
    Next -->|是| Loop
    Next -->|否| FinalSort["按 start 位置排序"]
    FinalSort --> Output["返回去重后的 List[SensitiveMatch]"]
```

**去重算法的核心实现**:

```python
def _deduplicate(self, matches: List[SensitiveMatch]) -> List[SensitiveMatch]:
    if not matches:
        return []
    matches.sort(key=lambda m: (m.start, -m.confidence, m.metadata.get('priority', 50)))
    result = []
    for m in matches:
        handled = False
        for i, ex in enumerate(result):
            if not m.overlaps_with(ex):
                continue
            # 不同类型 → 一个包含在另一个内部 → 保留两者
            if m.type != ex.type:
                m_in_ex = m.start >= ex.start and m.end <= ex.end
                ex_in_m = ex.start >= m.start and ex.end <= m.end
                if m_in_ex or ex_in_m:
                    continue  # skip, keep both
            # 相同类型或相近范围 → 按优先级/置信度去重
            if self._should_replace(ex, m):
                result[i] = m
            handled = True
            break
        if not handled:
            result.append(m)
    result.sort(key=lambda m: m.start)
    return result
```

**关键特性: 不同类型包含关系保留**

去重算法会保留不同类型之间的包含关系。例如:
- IP 地址嵌套在 URL 中 → 两者都保留（IP 是 `ip_address` 类型，URL 是 `url` 类型）
- 邮箱嵌套在连接字符串中 → 两者都保留

---

## 4. 插件系统详解

### 4.1 @rule 装饰器机制

`@rule` 装饰器允许在类级别声明插件元数据:

```python
@rule(
    name="id_card",       # 插件唯一标识
    type="id_card",       # 匹配类型字符串
    description="Chinese 18-digit ID card with checksum validation",
    priority=5,           # 去重优先级（数值越小越优先）
    version="1.0",        # 可选版本号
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
    meta: PluginMeta       # 插件元数据
    _patterns: list = []   # 检测模式列表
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

### 4.3 插件系统类图

```mermaid
classDiagram
    class DetectorPlugin {
        +PluginMeta meta
        +list _patterns
        +dict _rule_meta
        +detect(text, offset) List~SensitiveMatch~
        +enable()
        +disable()
        +is_enabled bool
    }

    class PluginMeta {
        +str name
        +str type
        +str description
        +str version
        +int priority
        +bool enabled
    }

    class PluginLoader {
        +Path plugins_dir
        +discover() List~str~
        +load_plugin(name) DetectorPlugin
        +load_all() Dict
        +get_plugin(name) DetectorPlugin
        +enable_only(names)
        +get_enabled() List~DetectorPlugin~
        +list_plugins() List~Dict~
    }

    class PluginEntityRecognizer {
        +DetectorPlugin _plugin
        +analyze(text, entities, nlp_artifacts) List~RecognizerResult~
    }

    class EntityRecognizer {
        <<Presidio>>
        +analyze()* List~RecognizerResult~
    }

    class PhonePlugin {
        +_patterns: 4 个正则
    }
    class IDCardPlugin {
        +_patterns: 1 个正则
        +_validate(value) bool
    }
    class BankCardPlugin {
        +_patterns: 2 个正则
        +_validate(value) bool
    }
    class APIKeyPlugin {
        +_patterns: 9 个模式
        +detect(text, offset) list
    }
    class PasswordPlugin {
        +_patterns: 2 个正则
        +_exclude: set
    }
    class JWTPlugin {
        +_patterns: 1 个正则
        +_validate(value) bool
    }
    class SensitiveKeyPlugin {
        +_SENSITIVE_KEYS: list
        +detect(text, offset) list
    }
    class URLPlugin {
        +_patterns: 1 个正则
        +_sensitive_keywords: list
        +_validate(value) bool
    }

    EntityRecognizer <|-- PluginEntityRecognizer
    DetectorPlugin <|-- PhonePlugin
    DetectorPlugin <|-- IDCardPlugin
    DetectorPlugin <|-- BankCardPlugin
    DetectorPlugin <|-- APIKeyPlugin
    DetectorPlugin <|-- PasswordPlugin
    DetectorPlugin <|-- JWTPlugin
    DetectorPlugin <|-- SensitiveKeyPlugin
    DetectorPlugin <|-- URLPlugin
    PluginEntityRecognizer o-- DetectorPlugin : _plugin
    DetectorPlugin *-- PluginMeta : meta
    PluginLoader o-- DetectorPlugin : _plugins
```

### 4.4 内置 detect() 循环

基类提供了一个开箱即用的 `detect()` 方法:

```python
def detect(self, text: str, offset: int = 0) -> List[SensitiveMatch]:
    matches = []
    for entry in self._patterns:
        # 1. 解析模式条目
        if isinstance(entry, tuple):
            pat, extra = entry
            if isinstance(extra, float):
                confidence, use_group = extra, False
            elif isinstance(extra, bool):
                confidence, use_group = 1.0, extra
            else:
                confidence, use_group = 1.0, False
        else:
            pat = entry
            confidence, use_group = 1.0, False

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
            exclude = getattr(self, '_exclude', None)
            if exclude and value.lower().strip('\'"') in exclude:
                continue

            matches.append(SensitiveMatch(
                type=self.meta.type, value=value,
                start=s, end=e, confidence=confidence,
            ))
    return matches
```

### 4.5 _patterns 格式

`_patterns` 支持三种格式:

```python
# 格式 1: 纯正则，默认置信度 1.0
_patterns = [re.compile(r'\d+')]

# 格式 2: (正则, 置信度) 元组
_patterns = [
    (re.compile(r'ghp_[a-zA-Z0-9]{36}'), 1.0),     # 高置信度
    (re.compile(r'AKIA[A-Z0-9]{16}'), 0.95),         # 稍低置信度
    (re.compile(r'(?i)secret\s*[:=]\s*["\']?([a-zA-Z0-9_\-]{20,})'), 0.6),  # 低置信度
]

# 格式 3: (正则, use_capture_group) 元组 — 使用第一个捕获组作为检测值
_patterns = [
    (re.compile(r'(?i)password\s*(?:=|:)\s*["\']?([^\s\'"<>;]{4,30})'), True),
]
```

### 4.6 _validate 钩子

`_validate()` 方法用于自定义验证逻辑，最典型的例子是身份证校验码验证:

```python
class IDCardPlugin(DetectorPlugin):
    _WEIGHTS = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
    _CHECK = '10X98765432'

    def _validate(self, value: str) -> bool:
        """验证身份证校验码"""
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

银行卡插件使用 Luhn 算法:

```python
class BankCardPlugin(DetectorPlugin):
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

### 4.7 自定义 detect() 覆写

某些插件需要比 `_patterns` 循环更复杂的检测逻辑，直接覆写 `detect()` 方法:

**SensitiveKeyPlugin** — 动态构建正则，提取键值对:

```python
class SensitiveKeyPlugin(DetectorPlugin):
    _SENSITIVE_KEYS = [
        'password', 'passwd', 'pwd', 'secret', 'token', 'api_key', ...
    ]

    def __init__(self):
        super().__init__()
        key_group = '|'.join(re.escape(k) for k in self._SENSITIVE_KEYS)
        self._patterns = [
            (re.compile(rf'(?i)(?:^|(?<=\s))({key_group})\s*(?:=|:)\s*["\']?([^\s\'"<>;,\{{\]]{{4,100}})'), True),
            (re.compile(rf'(?i)["\']({key_group})["\']\s*:\s*["\']([^"\']{{4,100}})["\']'), True),
        ]

    def detect(self, text: str, offset: int = 0) -> list:
        # 自定义 detect：提取 group(1) 为键名，group(2) 为值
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

**APIKeyPlugin** — 处理多种 API key 格式，支持捕获组:

```python
class APIKeyPlugin(DetectorPlugin):
    def detect(self, text: str, offset: int = 0) -> list:
        matches = []
        for entry in self._patterns:
            pat, conf = entry if isinstance(entry, tuple) else (entry, 1.0)
            for m in pat.finditer(text):
                v = m.group(1) if m.lastindex and m.group(1) else m.group()
                s = (m.start(1) if m.lastindex else m.start()) + offset
                e = (m.end(1) if m.lastindex else m.end()) + offset
                matches.append(SensitiveMatch(
                    type=self.meta.type, value=v, start=s, end=e, confidence=conf))
        return matches
```

### 4.8 PluginLoader 动态发现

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

### 4.9 插件优先级体系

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

**当前插件优先级排序**:

| 优先级 | 插件           | 类型             | 说明                        |
|--------|--------------|----------------|---------------------------|
| 5      | id_card      | id_card         | 身份证 — 高优先级，确定性高      |
| 8      | sensitive_key | sensitive_key   | 敏感键值 — 早期匹配，避免被泛化规则覆盖 |
| 10     | phone        | phone           | 手机号                       |
| 20     | bank_card    | bank_card       | 银行卡                       |
| 30     | api_key      | api_key         | API Key                    |
| 35     | password     | password        | 密码模式                       |
| 40     | jwt          | jwt             | JWT Token                  |
| 45     | url          | url             | 敏感 URL                    |

优先级在去重时用于冲突解决: 当两个同类型结果重叠时，优先级数值更低的（即更重要的）胜出。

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

类似 DOCX，处理方式:

- 遍历所有幻灯片
- 遍历每个形状 (shape)
- 处理文本框中的段落
- 应用 run-spanning 算法

### 5.2 代码处理器 (tree-sitter) — 两阶段扫描

```mermaid
flowchart TD
    Source["源代码文件"] --> Parse["tree-sitter AST 解析"]
    Parse --> ASTCheck{"AST 解析\n成功?"}
    ASTCheck -->|失败| Fallback["回退: 纯文本扫描\nscan_text(source)"]
    ASTCheck -->|成功| Phase1["阶段 1: AST 扫描"]
    Phase1 --> WalkAST["遍历 AST 节点"]
    WalkAST --> StringNodes["字符串节点\n(string_literal, etc.)"]
    WalkAST --> CommentNodes["注释节点\n(comment, etc.)"]
    StringNodes --> ScanNode["scan_text(node_text,\noffset=node.start_byte)"]
    CommentNodes --> ScanNode
    ScanNode --> ASTMatches["AST 阶段匹配结果"]

    Phase1 --> Phase2["阶段 2: 逐行直接插件扫描"]
    Phase2 --> SplitLines["按行分割源代码"]
    SplitLines --> PluginLoop["遍历 enabled_plugins"]
    PluginLoop --> DirectDetect["plugin.detect(line,\noffset=line_start)"]
    DirectDetect --> DedupCheck{"(start, end, type)\n是否已存在?"}
    DedupCheck -->|已存在| SkipLine["跳过"]
    DedupCheck -->|不存在| AddMatch["添加到匹配列表"]
    SkipLine --> NextLine
    AddMatch --> NextLine

    ASTMatches --> Merge["合并两阶段结果"]
    NextLine --> Merge
    Merge --> TypePriority["按类型优先级去重\npassword=1, api_key=2,\njwt=3, sensitive_key=99"]
    TypePriority --> Output["返回最终匹配列表"]
```

**核心优势**: 利用 AST（抽象语法树）精确识别字符串和注释，避免误报。

**阶段 1: AST 扫描** — 通过 tree-sitter 解析代码为 AST，只扫描字符串和注释节点:

```python
STRING_NODE_TYPES = {
    'string', 'string_literal', 'interpreted_string_literal',
    'raw_string_literal', 'char_literal', 'template_string',
}
COMMENT_NODE_TYPES = {'comment', 'line_comment', 'block_comment'}

# 扫描字符串和注释节点
for node, kind in self._find_strings_and_comments(root):
    text = self._source[node.start_byte:node.end_byte]
    node_matches = scanner_engine.scan_text(text, offset=node.start_byte)
    matches.extend(node_matches)
```

**阶段 2: 逐行直接插件扫描** — 针对需要完整行上下文的模式（如 `password=...`, `DB_PASSWORD = "..."`):

```python
existing = {(m.start, m.end, m.type) for m in matches}
offset = 0
for line in self._source.splitlines():
    line_start = self._source.find(line, offset)
    if line_start < 0:
        offset += len(line) + 1
        continue
    for plugin in scanner_engine.enabled_plugins:
        for m in plugin.detect(line, offset=line_start):
            if (m.start, m.end, m.type) not in existing:
                matches.append(m)
                existing.add((m.start, m.end, m.type))
    offset = line_start + len(line) + 1
```

**阶段 2 为什么重要**: 像 `password=xxx`、`api_key=xxx` 这样的模式需要完整的行上下文才能正确匹配。AST 扫描只提取字符串字面量的内容（如 `"xxx"`），丢失了赋值语句的左侧。阶段 2 直接调用每个插件的 `detect()` 方法扫描完整行，补齐了这类上下文相关检测。

**最终去重**:

```python
# 同位置不同类型: 优先保留具体类型，sensitive_key 优先级最低
type_priority = {'password': 1, 'api_key': 2, 'jwt': 3, 'sensitive_key': 99}
span_map = {}
for m in matches:
    span = (m.start, m.end)
    if span not in span_map:
        span_map[span] = m
    elif type_priority.get(m.type, 50) < type_priority.get(span_map[span].type, 50):
        span_map[span] = m
```

**支持的语言**:

- Python, JavaScript/JSX/TS/TSX
- Java, Go, Rust
- C/C++, Bash

### 5.3 配置文件处理器

**简化设计**: 配置文件处理器不再包含 `SENSITIVE_KEY_PATTERNS` 或 `is_sensitive_key()` 函数。所有检测逻辑统一通过 `scanner_engine.scan_text()` 完成，敏感键检测由 `sensitive_key` 插件负责。

```python
def _scan_value(scanner_engine, value: str, raw_content: str, key_path: str, matches: list):
    """Scan a string value and add matches with positions in raw content."""
    found = scanner_engine.scan_text(value)
    for m in found:
        pos = raw_content.find(m.value)
        if pos >= 0:
            matches.append(SensitiveMatch(
                type=m.type, value=m.value,
                start=pos, end=pos + len(m.value),
                confidence=m.confidence, metadata={"key": key_path}
            ))
```

**好处**:
1. 统一检测入口 — 所有敏感信息检测走同一条路径 (`scan_text`)
2. 敏感键检测作为插件 — `sensitive_key` 插件负责匹配 `password=xxx` 等模式
3. 无需在配置处理器中硬编码敏感键列表 — 减少维护成本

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

```mermaid
sequenceDiagram
    participant User as 用户
    participant CLI as CLI (cli.py)
    participant Disp as Dispatcher
    participant Handler as Handler
    participant Engine as PresidioScannerEngine
    participant Presidio as AnalyzerEngine
    participant Plugin as 插件 detect()

    User->>CLI: redact 命令
    CLI->>CLI: create_default_engine()
    CLI->>Engine: load_plugins()
    Engine->>Engine: PluginLoader.load_all()
    Engine->>Engine: 创建 PluginEntityRecognizer
    Engine->>Presidio: AnalyzerEngine(registry)

    CLI->>Disp: process_file()
    Disp->>Handler: get_handler() → 实例化处理器
    Handler->>Handler: load() — 加载文件

    Handler->>Engine: scan_text(text)
    Engine->>Engine: 构建 all_entities 列表
    Engine->>Presidio: analyze(text, entities)
    Presidio->>Presidio: spaCy NLP 识别 PERSON, LOCATION
    Presidio->>Presidio: 内置识别器: EMAIL, IP, CREDIT_CARD, SSN
    Presidio->>Plugin: PluginEntityRecognizer.analyze()
    Plugin->>Plugin: plugin.detect(text)
    Plugin-->>Presidio: List[RecognizerResult]
    Presidio-->>Engine: List[RecognizerResult]
    Engine->>Engine: 置信度过滤 (score >= 0.3)
    Engine->>Engine: _deduplicate() — 去重
    Engine-->>Handler: List[SensitiveMatch]

    Handler->>Engine: redact_text(text, matches, strategy)
    Engine-->>Handler: (redacted_text, details)
    Handler->>Handler: save() — 保存脱敏文件
    Handler-->>CLI: (output_path, report_dict)
    CLI->>User: 显示结果 + 报告
```

### 6.2 代码处理器特殊数据流

```mermaid
sequenceDiagram
    participant CodeH as CodeHandler
    participant Engine as PresidioScannerEngine
    participant AST as tree-sitter AST
    participant Plugins as enabled_plugins

    CodeH->>AST: parse(source) → AST
    AST-->>CodeH: root_node

    Note over CodeH: 阶段 1: AST 扫描
    CodeH->>CodeH: _find_strings_and_comments(root)
    loop 每个 string/comment 节点
        CodeH->>Engine: scan_text(node_text, offset)
        Engine-->>CodeH: node_matches
    end

    Note over CodeH: 阶段 2: 逐行直接插件扫描
    CodeH->>CodeH: splitlines()
    loop 每一行
        loop 每个启用插件
            CodeH->>Plugins: plugin.detect(line, offset)
            Plugins-->>CodeH: line_matches (去重检查)
        end
    end

    CodeH->>CodeH: 合并 + 类型优先级去重
    CodeH-->>CodeH: 最终 List[SensitiveMatch]
```

---

## 7. 脱敏策略

### 7.1 策略枚举

```python
class RedactionStrategy(Enum):
    MASK = "mask"      # 默认：保留部分字符
    FULL = "full"      # 全星号
    PARTIAL = "partial" # 保留首尾各2字符
    HASH = "hash"      # SHA256 哈希
    REPLACE = "replace" # 替换为 [TYPE_REDACTED]
```

### 7.2 实现细节

```python
def _apply(self, original: str, value: str, strategy: RedactionStrategy,
           match_type: str) -> str:
    if strategy == RedactionStrategy.FULL:
        return '*' * len(original)

    elif strategy == RedactionStrategy.MASK:
        # 保留前 1/3 和后 1/3，中间替换为 *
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

| 原始值                 | MASK            | FULL              | PARTIAL    | HASH          | REPLACE               |
|---------------------|-----------------|-------------------|------------|---------------|-----------------------|
| `13812345678`       | `138****5678`   | `***********`     | `13****78` | `a3f5e2b1...` | `[phone_REDACTED]`    |
| `password123`       | `pas***23`      | `**********`      | `pa****23` | `ef92b778...` | `[password_REDACTED]` |
| `hello@example.com` | `hel***ple.com` | `***************` | `he***om`  | `fd4a8c21...` | `[email_REDACTED]`    |
| `eyJhbGci...`       | `eyJ***...`     | `**********`      | `ey****..` | `7b3d8f2a...` | `[jwt_REDACTED]`      |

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
4. **Presidio 兼容**: Presidio 的 `entity_type` 也是字符串，直接映射无需转换层

```python
# 插件开发者只需：
@rule(type="my_custom_type", ...)
class MyPlugin(DetectorPlugin):
    ...

# 无需修改 SensitiveMatch 或任何核心代码
```

### 8.2 为什么从 PatternRecognizer 改为 EntityRecognizer？

| 方面              | PatternRecognizer          | EntityRecognizer (当前)     |
|-----------------|----------------------------|---------------------------|
| 注册方式            | 构建 Presidio Pattern 对象列表 | 重写 analyze() 方法          |
| 捕获组支持           | 不支持（只用完整匹配）              | 支持（detect() 内处理）        |
| 自定义 detect()    | 不支持                        | 完全支持                      |
| _validate 钩子    | 通过 validate_result() 桥接    | 在 detect() 内直接调用         |
| 代码复杂度           | 需要模式转换桥接                  | 简洁，直接调用 plugin.detect()  |

**结论**: `EntityRecognizer` 是更自然的适配器基类，直接委托给插件的 `detect()` 方法，无需额外的模式转换步骤。

### 8.3 为什么删除 email.py、ip_address.py、credit_card.py？

| 插件            | 删除原因                                |
|---------------|-------------------------------------|
| email.py      | Presidio `EMAIL_ADDRESS` 识别器覆盖更全面      |
| ip_address.py | Presidio `IP_ADDRESS` 识别器支持 IPv4/IPv6 |
| credit_card.py | Presidio `CREDIT_CARD` 识别器含 Luhn 校验   |

**好处**: 减少维护负担，避免自定义插件和 Presidio 内置识别器的重复检测。

### 8.4 为什么禁用某些 Presidio 内置实体？

| 实体            | 禁用原因                                    | 替代方案                     |
|---------------|-----------------------------------------|--------------------------|
| PHONE_NUMBER  | IP 地址如 `192.168.1.100` 被误报为电话号码         | 自定义 `phone` 插件 (priority=10) |
| DATE_TIME     | 电话号码和身份证号中的日期部分触发误报                     | 不需要日期时间检测               |
| URL           | 匹配过于宽泛，普通文本中大量 URL 不含敏感信息               | 自定义 `url` 插件 (priority=45)   |

### 8.5 为什么 sensitive_key 的 type 从 "other" 改为 "sensitive_key"？

1. **语义清晰**: `sensitive_key` 比 `other` 更准确地描述检测到的内容
2. **报告可读性**: 在脱敏报告中，`[sensitive_key_REDACTED]` 比 `[other_REDACTED]` 更有用
3. **按类型过滤**: 用户可以针对特定类型配置策略（如只脱敏 sensitive_key 类型）
4. **去重逻辑**: 在代码处理器的类型优先级系统中，`sensitive_key` 有明确的优先级位置（99，最低）

### 8.6 为什么配置处理器不再有 SENSITIVE_KEY_PATTERNS？

**之前的设计**: 配置处理器内置 `SENSITIVE_KEY_PATTERNS` 列表和 `is_sensitive_key()` 函数，在扫描时手动检查键名。

**当前的设计**: 所有检测逻辑通过 `scanner_engine.scan_text()` 统一处理，敏感键模式由 `sensitive_key` 插件负责。

**好处**:
1. **单一职责**: 配置处理器只负责文件解析，不负责检测逻辑
2. **统一路径**: 所有文件类型共享同一检测引擎，行为一致
3. **维护简单**: 新增敏感键名只需修改 `sensitive_key` 插件，不需要修改处理器

### 8.7 为什么 Presidio + 自定义插件？

| 方面     | Presidio      | 自定义插件            | 结合优势      |
|--------|---------------|------------------|-----------|
| NLP 能力 | spaCy 人名、地名   | 无                | 获得 NLP 识别 |
| 中文支持   | 弱             | 强                | 互补覆盖      |
| 校验逻辑   | 固定            | `_validate` 钩子   | 灵活验证      |
| 性能     | NLP 较慢        | 纯正则快             | 可选择性使用    |
| 置信度    | 内置评分          | 自定义评分            | 统一去重      |

**结论**: Presidio 提供 NLP 和通用实体检测基础设施，自定义插件提供中文特定模式、上下文相关检测和复杂验证逻辑。

### 8.8 为什么 @rule 装饰器？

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

### 8.9 为什么分离 Handler 和 Engine？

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
├── main.py                      # 入口点
├── cli.py                       # CLI 实现 (Click + Rich)
├── file_dispatcher.py           # 文件类型分发
├── report_generator.py          # 报告生成
├── scanner/
│   ├── __init__.py
│   ├── models.py               # 数据模型 (SensitiveMatch, RedactionStrategy, etc.)
│   ├── engine.py               # 向后兼容别名: ScannerEngine = PresidioScannerEngine
│   ├── presidio_engine.py      # Presidio 集成引擎 + PluginEntityRecognizer
│   └── plugin_interface.py     # 插件基础设施: DetectorPlugin, @rule, PluginLoader
├── handlers/
│   ├── __init__.py
│   ├── office_handler.py       # DOCX / XLSX / PPTX (run-spanning 算法)
│   ├── code_handler.py         # 源代码文件 (tree-sitter 两阶段扫描)
│   ├── config_handler.py       # JSON / YAML / TOML / INI / ENV
│   └── plaintext_handler.py    # 纯文本 (.txt, .md, .log, .csv)
├── plugins/                    # 自定义检测插件
│   ├── __init__.py
│   ├── phone.py                # 手机号       priority=10
│   ├── id_card.py              # 身份证       priority=5
│   ├── bank_card.py            # 银行卡       priority=20
│   ├── api_key.py              # API Key     priority=30
│   ├── password.py             # 密码模式     priority=35
│   ├── jwt.py                  # JWT Token   priority=40
│   ├── sensitive_key.py        # 敏感键值     priority=8
│   └── url.py                  # 敏感 URL    priority=45
├── tests/
│   ├── fixtures/
│   └── output/
└── docs/
    └── architecture.md         # 本文档
```

### B. 扩展开发指南

**新增文件类型支持**:

1. 在 `handlers/` 下创建新的处理器类
2. 实现 `load()`, `scan()`, `redact()`, `save()`, `process()` 方法
3. 在 `file_dispatcher.py` 的 `FILE_TYPE_MAP` 中添加扩展名映射

**新增敏感信息类型**:

1. 在 `plugins/` 下创建新文件
2. 使用 `@rule` 装饰器定义元数据（包括 `priority`）
3. 继承 `DetectorPlugin`
4. 定义 `_patterns` 和可选的 `_validate` 方法
5. 如需复杂检测逻辑，覆写 `detect()` 方法

**示例: 添加新插件**:

```python
# plugins/my_detector.py
import re
from scanner.plugin_interface import DetectorPlugin, rule

@rule(
    name="my_detector",
    type="my_detector",
    description="检测自定义敏感信息",
    priority=25,  # 在 bank_card(20) 和 api_key(30) 之间
)
class MyDetectorPlugin(DetectorPlugin):
    _patterns = [
        re.compile(r'MY_PATTERN_\d{10}'),
    ]

    def _validate(self, value: str) -> bool:
        # 可选: 自定义验证逻辑
        return True
```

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

**脱敏策略**:

- `mask`: 默认策略，保留首尾字符
- `full`: 全部替换为星号
- `partial`: 保留首尾各 2 字符
- `hash`: SHA256 哈希前 16 位
- `replace`: 替换为 `[TYPE_REDACTED]`

---

*本文档由 SecDoc 架构分析生成，最后更新: 2026-04-26*
