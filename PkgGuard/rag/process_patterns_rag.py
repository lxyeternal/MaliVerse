import json
import os
import sys
import glob
from pathlib import Path
import logging
import time
from tqdm import tqdm
from collections import Counter, defaultdict
import multiprocessing
from functools import partial
from utils.llm_client import LLMAgent


class PromptManager:
    """Prompt template manager"""
    def __init__(self, prompts_dir):
        self.prompts_dir = prompts_dir
        self.templates = {}
        self._load_templates()
    
    def _load_templates(self):
        template_files = {
            'system_prompt': 'system_prompt.txt',
            'user_prompt': 'user_prompt.txt',
            'user_prompt_with_similar_contexts': 'user_prompt_with_similar_contexts.txt'
        }
        for template_name, filename in template_files.items():
            file_path = os.path.join(self.prompts_dir, filename)
            try:
                with open(file_path, 'r', encoding='utf-8') as f:
                    self.templates[template_name] = f.read()
                logger.info(f"Loaded prompt template: {template_name}")
            except FileNotFoundError:
                logger.warning(f"Prompt template file not found: {file_path}")
                self.templates[template_name] = ""
    
    def get_template(self, template_name):
        return self.templates.get(template_name, "")
    
    def format_template(self, template_name, **kwargs):
        template = self.get_template(template_name)
        for key, value in kwargs.items():
            placeholder = "{" + key + "}"
            template = template.replace(placeholder, str(value))
        return template

class Config:
    """配置类 - 所有配置项在此集中定义"""
    OUTPUT_DIR = "./pattern_analysis_results"
    LABEL = "malware"
    RAG_CONTEXT_DB_PATH = "./rag_context_db.json"
    RAG_TOP_K = 3
    RAG_SIMILARITY_THRESHOLD = 0.6
    PROCESSES = 8
    TEST_MODE = False
    TEST_LIMIT = 2
    BUILD_DB_ONLY = False
    PROMPTS_DIR = str(PyGuardConfig.PROMPTS_DIR / "rag_prompts")

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler("pattern_rag_analysis.log"),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

class RAGContextDB:
    """RAG 代码上下文数据库"""
    def __init__(self):
        self.db_path = Config.RAG_CONTEXT_DB_PATH
        self.contexts = []
        self.llm_agent = LLMAgent()
        self.prompt_manager = PromptManager(Config.PROMPTS_DIR)
        self.load_db()
    
    def load_db(self):
        if os.path.exists(self.db_path):
            try:
                with open(self.db_path, 'r', encoding='utf-8') as f:
                    self.contexts = json.load(f)
                logger.info(f"Loaded {len(self.contexts)} context records")
            except Exception as e:
                logger.error(f"Failed to load RAG context database: {e}")
                self.contexts = []
        else:
            logger.info("RAG context database does not exist, will create a new one")
            self.contexts = []
    
    def save_db(self):
        try:
            with open(self.db_path, 'w', encoding='utf-8') as f:
                json.dump(self.contexts, f, indent=2, ensure_ascii=False)
            logger.info(f"Saved {len(self.contexts)} context records to database")
        except Exception as e:
            logger.error(f"Failed to save RAG context database: {e}")
    
    def add_context(self, code_context, api_sequence=None, file_info=None, label=None):
        context_entry = {
            "code_context": code_context,
            "api_sequence": api_sequence,
            "file_info": file_info,
            "label": label
        }
        self.contexts.append(context_entry)
    
    def find_similar_contexts(self, query_context, top_k=None):
        """查找相似代码上下文（核心：通过 LLM 计算相似度）"""
        if not self.contexts:
            logger.warning("RAG context database is empty, cannot retrieve similar contexts")
            return []
        
        top_k = top_k or Config.RAG_TOP_K
        try:
            similarity_prompt_template = """
Please calculate the similarity between the following code snippet and the reference code snippets in the code library, and return the {top_k} most similar results.
Similarity should be based on code functionality, structure, and intent, not just surface text similarity.

Query code:
```python
{query_context}
```

Reference code library:
{reference_contexts}

Please return the indices and similarity scores (0-1) of the {top_k} most similar code snippets in JSON format: [{"index": 0, "score": 0.95}, ...]
"""
            reference_contexts = ""
            for i, ctx in enumerate(self.contexts):
                reference_contexts += f"\n[{i}] ```python\n{ctx['code_context']}\n```\n"
            
            prompt = similarity_prompt_template.format(
                top_k=top_k,
                query_context=query_context,
                reference_contexts=reference_contexts
            )
            
            response = self.llm_agent.perform_query(
                messages=[
                    {"role": "system", "content": "You are a code similarity analysis expert."},
                    {"role": "user", "content": prompt}
                ],
                response_format={"type": "json_object"}
            )
            
            result = json.loads(response)
            if not isinstance(result, dict) or "results" not in result:
                logger.warning(f"LLM returned incorrect similarity result format: {result}")
                return []
            
            similar_results = result.get("results", [])
            filtered_results = [r for r in similar_results if r.get("score", 0) >= Config.RAG_SIMILARITY_THRESHOLD]
            
            similar_contexts = []
            for r in filtered_results:
                idx = r.get("index")
                if isinstance(idx, int) and 0 <= idx < len(self.contexts):
                    context = self.contexts[idx].copy()
                    context["similarity_score"] = r.get("score", 0)
                    similar_contexts.append(context)
            return similar_contexts
        except Exception as e:
            logger.error(f"Error finding similar contexts: {e}")
            return []
    
    def build_from_patterns(self, pattern_dirs, limit=None):
        for pattern_dir, label in pattern_dirs:
            self.build_from_single_pattern_dir(pattern_dir, label, limit)
        logger.info(f"RAG context database construction completed, total {len(self.contexts)} records")
        self.save_db()
    
    def build_from_single_pattern_dir(self, pattern_dir, label, limit=None):
        logger.info(f"Building RAG context database from {pattern_dir}, label: {label}")
        json_files = glob.glob(os.path.join(pattern_dir, "*.json"))
        logger.info(f"Found {len(json_files)} JSON files")
        
        if limit and limit > 0:
            json_files = json_files[:limit]
            logger.info(f"Will process first {limit} files")
        
        for json_file in tqdm(json_files, desc=f"Processing {label} files"):
            patterns = extract_api_sequence_and_context(json_file)
            for api_sequence, code_context, file_info in patterns:
                self.add_context(code_context, api_sequence, file_info, label)

def extract_api_sequence_and_context(json_file_path):
    """从 JSON 文件提取 API 序列和代码上下文"""
    try:
        with open(json_file_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        
        results = []
        entries = [entry for entry in data if "metadata" not in entry]
        
        for entry in entries:
            if "pattern analysis" in entry:
                contextual_code = entry["pattern analysis"].get("contextual_code", "")
                api_sequence = []
                if "mapped_sequence" in entry["pattern analysis"]:
                    mapped_sequence = entry["pattern analysis"]["mapped_sequence"]
                    api_sequence = [item["id"] for item in mapped_sequence if "id" in item]
                
                file_info = {
                    "pyfile": entry.get("pyfile", "unknown"),
                    "package": os.path.basename(json_file_path).replace(".json", ""),
                    "json_path": json_file_path
                }
                if contextual_code:
                    results.append((api_sequence, contextual_code, file_info))
        return results
    except Exception as e:
        logger.error(f"Error processing file {json_file_path}: {e}")
        return []

def analyze_with_llm(code_context, api_sequence, file_info, expected_label=None, rag_db=None):
    """使用 LLM 分析代码片段（核心检测逻辑）"""
    llm_agent = LLMAgent()
    prompt_manager = PromptManager(Config.PROMPTS_DIR)
    
    prompt_params = {
        "code_context": code_context,
        "pyfile": file_info['pyfile'],
        "package": file_info['package']
    }
    
    if (not api_sequence or len(api_sequence) == 0) and rag_db:
        similar_contexts = rag_db.find_similar_contexts(code_context)
        if similar_contexts:
            similar_contexts_str = ""
            for i, ctx in enumerate(similar_contexts):
                api_seq = ctx.get("api_sequence", [])
                api_seq_str = " -> ".join(api_seq) if api_seq else "Unknown"
                score = ctx.get("similarity_score", 0)
                label = ctx.get("label", "Unknown")
                similar_contexts_str += f"\nSimilar Code {i+1} (Similarity: {score:.2f}, Label: {label}):\n"
                similar_contexts_str += f"```python\n{ctx['code_context'][:300]}...\n```\n"
                similar_contexts_str += f"API Sequence: {api_seq_str}\n"
            prompt_params["similar_contexts"] = similar_contexts_str
            prompt = prompt_manager.format_template('user_prompt_with_similar_contexts', **prompt_params)
        else:
            prompt_params["api_sequence"] = "[No API sequence detected]"
            prompt = prompt_manager.format_template('user_prompt', **prompt_params)
    else:
        prompt_params["api_sequence"] = ' -> '.join(api_sequence) if api_sequence else "[No API sequence detected]"
        prompt = prompt_manager.format_template('user_prompt', **prompt_params)

    try:
        system_prompt = prompt_manager.get_template('system_prompt')
        response = llm_agent.perform_query(
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": prompt}
            ],
            response_format={"type": "json_object"}
        )
        
        result = json.loads(response)
        result["file_info"] = file_info
        result["api_sequence"] = api_sequence
        result["code_context"] = code_context
        if expected_label:
            result["expected_label"] = expected_label
        return result
    except Exception as e:
        logger.error(f"LLM analysis failed: {e}")
        return {
            "risk_level": "unknown",
            "confidence": 0.0,
            "reasoning": f"Analysis failed: {str(e)}",
            "error": True,
            "file_info": file_info,
            "api_sequence": api_sequence
        }

def process_single_json(json_file, output_dir, expected_label=None, rag_db=None):
    file_basename = os.path.basename(json_file)
    process_id = os.getpid()
    process_logger = logging.getLogger(f"process_{process_id}")
    process_logger.info(f"Process {process_id} started processing file: {file_basename}")
    
    patterns = extract_api_sequence_and_context(json_file)
    processed_patterns = 0
    results_data = []
    
    for i, (api_sequence, contextual_code, file_info) in enumerate(patterns):
        try:
            has_api_sequence = bool(api_sequence and len(api_sequence) > 0)
            process_logger.info(
                f"Analyzing pattern {i+1}/{len(patterns)} from {file_basename}: "
                f"{' -> '.join(api_sequence[:3]) if has_api_sequence else '[No API sequence]'}"
            )
            
            result = analyze_with_llm(contextual_code, api_sequence, file_info, expected_label, rag_db)
            result["used_rag"] = not has_api_sequence and rag_db is not None
            
            output_file = os.path.join(output_dir, f"{file_info['package']}_pattern_{i+1}.json")
            with open(output_file, 'w', encoding='utf-8') as f:
                json.dump(result, f, indent=2, ensure_ascii=False)
            
            results_data.append(result)
            processed_patterns += 1
            time.sleep(0.5)
        except Exception as e:
            process_logger.error(f"Error analyzing pattern: {e}")
    
    process_logger.info(f"Process {process_id} completed! Processed {processed_patterns}/{len(patterns)} patterns")
    return {
        "file": file_basename,
        "total_patterns": len(patterns),
        "processed_patterns": processed_patterns,
        "results": results_data
    }

def analyze_patterns(pattern_dir, output_dir, limit=None, expected_label=None, max_processes=None, rag_db=None):
    """并行分析多个 pattern 文件（核心：多进程处理）"""
    os.makedirs(output_dir, exist_ok=True)
    json_files = glob.glob(os.path.join(pattern_dir, "*.json"))
    logger.info(f"Found {len(json_files)} JSON files")
    
    if limit and limit > 0:
        json_files = json_files[:limit]
        logger.info(f"Will process first {limit} files")
    
    if not max_processes:
        max_processes = multiprocessing.cpu_count()
    
    num_processes = min(max_processes, len(json_files))
    logger.info(f"Will use {num_processes} processes for parallel processing")
    
    pool = multiprocessing.Pool(processes=num_processes)
    process_func = partial(process_single_json, output_dir=output_dir, expected_label=expected_label, rag_db=rag_db)
    results = list(tqdm(
        pool.imap(process_func, json_files),
        total=len(json_files),
        desc="Processing files"
    ))
    pool.close()
    pool.join()
    
    total_patterns = sum(result["total_patterns"] for result in results)
    processed_patterns = sum(result["processed_patterns"] for result in results)
    all_results_data = []
    for result in results:
        all_results_data.extend(result["results"])
    
    logger.info(f"Analysis completed! Processed {processed_patterns}/{total_patterns} patterns in total")
    
    summary = {
        "total_files": len(json_files),
        "total_patterns": total_patterns,
        "processed_patterns": processed_patterns,
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")
    }
    if all_results_data:
        summary.update(generate_analysis_statistics(all_results_data, expected_label))
    
    with open(os.path.join(output_dir, "analysis_summary.json"), 'w', encoding='utf-8') as f:
        json.dump(summary, f, indent=2, ensure_ascii=False)
    return summary

def generate_analysis_statistics(results_data, expected_label=None):
    stats = {
        "risk_levels": Counter(),
        "confidence_avg": 0,
        "used_rag_count": 0
    }
    correct_predictions = 0
    total_with_expected_label = 0
    
    for result in results_data:
        risk_level = result.get("risk_level", "unknown")
        stats["risk_levels"][risk_level] += 1
        confidence = result.get("confidence", 0)
        stats["confidence_avg"] += confidence
        
        if result.get("used_rag", False):
            stats["used_rag_count"] += 1
        
        if expected_label and "risk_level" in result:
            total_with_expected_label += 1
            predicted_label = "benign" if result["risk_level"].lower() in ["safe", "low", "benign"] else "malware"
            if predicted_label == expected_label:
                correct_predictions += 1
    
    if results_data:
        stats["confidence_avg"] /= len(results_data)
        stats["rag_usage_percent"] = (stats["used_rag_count"] / len(results_data)) * 100
    
    if total_with_expected_label > 0:
        stats["accuracy"] = correct_predictions / total_with_expected_label
    else:
        stats["accuracy"] = None
    
    stats["risk_levels"] = dict(stats["risk_levels"])
    return stats

def main():
    logger.info(f"Starting processing...")
    logger.info(f"Input directory: {Config.INPUT_DIR}")
    logger.info(f"Output directory: {Config.OUTPUT_DIR}")
    logger.info(f"Data label: {Config.LABEL}")
    logger.info(f"RAG database: {Config.RAG_CONTEXT_DB_PATH}")
    logger.info(f"CPU cores: {multiprocessing.cpu_count()}")
    logger.info(f"Using processes: {Config.PROCESSES if Config.PROCESSES else 'Auto (CPU cores)'}")
    
    os.makedirs(Config.OUTPUT_DIR, exist_ok=True)
    limit = Config.TEST_LIMIT if Config.TEST_MODE else None
    if Config.TEST_MODE:
        logger.info(f"Test mode enabled, will process only first {Config.TEST_LIMIT} files")
    
    logger.info("Initializing RAG context database...")
    rag_db = RAGContextDB(db_path=Config.RAG_CONTEXT_DB_PATH)
    
    if Config.BUILD_DB_ONLY or not rag_db.contexts:
        if Config.BUILD_DB_ONLY:
            logger.info("Build RAG context database mode enabled")
        elif not rag_db.contexts:
            logger.info("RAG context database is empty, need to build")
        
        rag_db.build_from_single_pattern_dir(Config.INPUT_DIR, Config.LABEL, limit)
        logger.info(f"RAG context database construction completed, total {len(rag_db.contexts)} records")
        
        if Config.BUILD_DB_ONLY:
            logger.info("RAG context database construction completed, program exits")
            return
    else:
        logger.info(f"Using existing RAG context database with {len(rag_db.contexts)} records")
    
    logger.info(f"Starting pattern analysis...")
    logger.info(f"Pattern directory: {Config.INPUT_DIR}")
    output_dir = os.path.join(Config.OUTPUT_DIR, Config.LABEL)
    summary = analyze_patterns(Config.INPUT_DIR, output_dir, limit, Config.LABEL, Config.PROCESSES, rag_db)
    
    overall_summary = {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "pattern_dir": Config.INPUT_DIR,
        "label": Config.LABEL,
        "summary": summary,
        "rag_context_db_size": len(rag_db.contexts),
        "rag_context_db_path": Config.RAG_CONTEXT_DB_PATH
    }
    
    summary_file = os.path.join(Config.OUTPUT_DIR, f"{Config.LABEL}_summary.json")
    with open(summary_file, 'w', encoding='utf-8') as f:
        json.dump(overall_summary, f, indent=2, ensure_ascii=False)
    logger.info(f"Analysis completed! Summary report saved to {summary_file}")

if __name__ == "__main__":
    multiprocessing.freeze_support()
    main()