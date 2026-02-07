"""PyGuard Detection Service Configuration"""
import os
from pathlib import Path
import json

class PyGuardConfig:
    """Configuration for PyGuard detection service (tools, prompts, RAG)"""
    
    # Detect runtime environment (Docker or local)
    IS_DOCKER = os.environ.get('DOCKER_ENV', 'false').lower() == 'true'
    
    if IS_DOCKER:
        # Docker environment paths
        PROJECT_ROOT = Path("/app")
        PYGUARD_ROOT = Path("/app/pkgguard")
    else:
        # Local development environment paths
        PROJECT_ROOT = Path(__file__).parent.parent.parent
        PYGUARD_ROOT = Path(__file__).parent.parent
    
    # PyGuard resources (prompts, API categories)
    RESOURCES_DIR = PYGUARD_ROOT / "resources"
    API_CATEGORIES_DIR = RESOURCES_DIR / "api_categories"
    PROMPTS_DIR = RESOURCES_DIR / "prompts"
    
    # RAG knowledge base
    RAG_DIR = PYGUARD_ROOT / "rag"
    RAG_DATABASE_DIR = RAG_DIR / "database" / "rag_knowledge_base"
    RAG_PATTERN_ANALYSIS_DIR = RAG_DIR / "pattern_analysis_results"
    
    # Configuration files
    CONFIGS_DIR = PYGUARD_ROOT / "configs"
    LLM_CONFIG_PATH = CONFIGS_DIR / "llm_config.json"
    
    # Outputs and logs
    OUTPUTS_DIR = PYGUARD_ROOT / "outputs"
    LOGS_DIR = Path("/app/pkgguard/logs") if IS_DOCKER else PYGUARD_ROOT / "logs"
    
    # External detection tools configuration
    TOOLS_DIR = PYGUARD_ROOT / "tools"
    OSSGADGET_DIR = TOOLS_DIR / "OSSGadget"
    OSSGADGET_BINARY = OSSGADGET_DIR / "oss-detect-backdoor"
    YARA_RULES_DIR = TOOLS_DIR / "PyPIWarehouse"
    YARA_SETUP_RULES = YARA_RULES_DIR / "setup_py_rules.yara"

    # Claude Agent Detector
    CLAUDE_DETECTOR_DIR = TOOLS_DIR / "claude_detector"
    CLAUDE_DETECTOR_KNOWLEDGE_DIR = CLAUDE_DETECTOR_DIR / "knowledge"
    
    # Package analysis configuration
    MAX_ANALYSIS_FILES = None  # None means analyze all files, or set to a number
    PACKAGE_UNDERSTANDING_MAX_TOKENS = 20000  # Max tokens for file content in package understanding
    
    # Tool execution timeout (seconds)
    TOOL_TIMEOUT = 600
    
    # Parallel execution configuration
    MAX_WORKERS = 5  # Default maximum number of parallel processes for tool execution
    
    _LLM_CONFIG_CACHE = None
    
    PROMPTS = {
        "code_slicing": ("code_prompts", "code_slicing_prompt.txt"),
        "package_understanding": ("code_prompts", "package_understand_prompt.txt"),
        "basic_detection": ("rag_prompts", "basic_detection_prompt.txt"),
        "pattern_analysis": ("rag_prompts", "pattern_analysis_prompt.txt"),
        "pure_pattern_instructions": ("rag_prompts", "pure_pattern_instructions.txt"),
    }
    
    @classmethod
    def get_prompt_path(cls, prompt_type: str, prompt_name: str) -> Path:
        return cls.PROMPTS_DIR / prompt_type / prompt_name
    
    @classmethod
    def get_prompt_by_name(cls, name: str) -> Path:
        if name not in cls.PROMPTS:
            raise ValueError(f"Unknown prompt name: {name}")
        prompt_type, prompt_file = cls.PROMPTS[name]
        return cls.get_prompt_path(prompt_type, prompt_file)
    
    @classmethod
    def get_api_category_path(cls, category_name: str) -> Path:
        return cls.API_CATEGORIES_DIR / category_name
    
    @classmethod
    def load_llm_config(cls) -> dict:
        if not cls.LLM_CONFIG_PATH.exists():
            raise FileNotFoundError(
                f"LLM config file not found: {cls.LLM_CONFIG_PATH}\n"
                "Please ensure llm_config.json is placed in configs/ directory"
            )
        with open(cls.LLM_CONFIG_PATH, 'r', encoding='utf-8') as f:
            return json.load(f)
    
    @classmethod
    def _get_llm_config_cache(cls) -> dict:
        if cls._LLM_CONFIG_CACHE is None:
            cls._LLM_CONFIG_CACHE = cls.load_llm_config()
        return cls._LLM_CONFIG_CACHE
    
    @classmethod
    def get_llm_setting(cls, key: str, default=None):
        return cls._get_llm_config_cache().get(key, default)
    
    @classmethod
    def get_file_analysis_workers(cls) -> int:
        value = cls.get_llm_setting("file_analysis_workers", cls.MAX_WORKERS)
        try:
            workers = int(value)
            return workers if workers > 0 else 1
        except (TypeError, ValueError):
            return cls.MAX_WORKERS
    
    @classmethod
    def ensure_tool_dirs(cls):
        """Create tool-related directories if they don't exist"""
        dirs = [
            cls.TOOLS_DIR,
            cls.OSSGADGET_DIR,
            cls.YARA_RULES_DIR
        ]
        for dir_path in dirs:
            dir_path.mkdir(parents=True, exist_ok=True)

