"""
RAG Knowledge Base Builder for Malware Detection
Builds comprehensive knowledge base from pattern data JSON files
"""

import json
import os
import pickle
from typing import Dict, List, Any, Tuple, Optional
from dataclasses import dataclass
import numpy as np
import faiss
import sys
from collections import defaultdict
import logging
from pathlib import Path
import multiprocessing
from concurrent.futures import ProcessPoolExecutor, as_completed
import tqdm
import time
import copy
import argparse

from utils.llm_client import LLMAgent
from configs.config import PyGuardConfig

class Config:
    OUTPUT_KB_DIR = str(PyGuardConfig.RAG_DATABASE_DIR)
    PROMPTS_DIR = str(PyGuardConfig.PROMPTS_DIR / "rag_prompts")
    PARALLEL_PROCESSES = 24
    PARALLEL_ENABLED = True

@dataclass
class PatternKnowledge:
    """Pattern subsequence knowledge extracted by LLM from multiple API sequences"""
    pattern_id: int
    pattern: List[str]
    pattern_type: str
    support: int
    coverage: Dict
    pattern_embedding: np.ndarray  # Precomputed embedding for pattern subsequence
    
    semantic_summary: str
    security_assessment: str
    typical_scenarios: List[str]
    
    benign_characteristics: List[str]
    malware_characteristics: List[str]
    distinction_rules: List[str]
    context_indicators: Dict

@dataclass
class CaseKnowledge:
    """Case-level knowledge with detailed context"""
    sequence_id: int
    filename: str
    label: str
    pattern_id: int
    case_action_sequence: List[Dict]
    code_context: str
    extracted_features: Dict
    similarity_embedding: np.ndarray  # Embedding for code context
    action_sequence_embedding: np.ndarray  # Embedding for action sequence
    
    case_summary: str
    key_behaviors: List[str]
    risk_indicators: List[str]

class PromptManager:
    """Manages prompt templates from external files"""
    
    def __init__(self, prompts_dir: str):
        self.prompts_dir = prompts_dir
        self.templates = {}
        self._load_templates()
    
    def _load_templates(self):
        """Load all prompt templates from files"""
        template_files = {
            'pattern_analysis': 'pattern_analysis_prompt.txt',
            'case_analysis': 'case_analysis_prompt.txt',
            'malware_detection': 'malware_detection_prompt.txt',
            'pure_pattern_instructions': 'pure_pattern_instructions.txt',
            'distinction_pattern_instructions': 'distinction_pattern_instructions.txt',
            'basic_detection': 'basic_detection_prompt.txt'
        }
        
        for template_name, filename in template_files.items():
            file_path = os.path.join(self.prompts_dir, filename)
            try:
                with open(file_path, 'r', encoding='utf-8') as f:
                    self.templates[template_name] = f.read()
            except FileNotFoundError:
                logging.warning(f"Prompt template file not found: {file_path}")
                self.templates[template_name] = ""
    
    def get_template(self, template_name: str) -> str:
        """Get a prompt template by name"""
        return self.templates.get(template_name, "")
    
    def format_template(self, template_name: str, **kwargs) -> str:
        """Format a template by directly replacing placeholders with values
        
        Uses simple string replacement instead of format() to avoid issues with
        special characters in the template (like JSON braces)
        """
        template = self.get_template(template_name)
        
        for key, value in kwargs.items():
            placeholder = "{" + key + "}"
            template = template.replace(placeholder, str(value))
        
        return template

class RAGKnowledgeBuilder:
    """Enhanced RAG Knowledge Builder for comprehensive pattern analysis"""
    
    def __init__(self):
        """Initialize RAG Knowledge Builder"""
        self.config = Config()
        self.llm_agent = LLMAgent()
        
        # Use LLMAgent for all embedding needs
        self.embedding_model = self.llm_agent.embedding_model
        
        self.prompt_manager = PromptManager(self.config.PROMPTS_DIR)
        
        self.pattern_knowledge: Dict[int, PatternKnowledge] = {}
        self.case_knowledge: Dict[int, CaseKnowledge] = {}
        
        self.pattern_to_cases: Dict[int, Dict[str, List[int]]] = {}
        
        self.pattern_to_pattern_ids: Dict[Tuple[str, ...], List[int]] = {}
        
        self.pattern_index = None
        self.case_index = None
        self.pattern_embeddings = {}
        self.case_embeddings = {}
        
        self.lock = None
        if self.config.PARALLEL_ENABLED:
            pass
        
        logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
        self.logger = logging.getLogger(__name__)

    def _get_embedding(self, text: str) -> np.ndarray:
        """Get embedding using LLMAgent's unified interface"""
        return self.llm_agent.generate_embedding(text)
    
    def load_pattern_data(self, json_file_path: str) -> Dict:
        """Load pattern data from JSON file"""
        if not os.path.exists(json_file_path):
            raise FileNotFoundError(f"Pattern data file not found: {json_file_path}")
        
        try:
            with open(json_file_path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            return data
        except json.JSONDecodeError as e:
            raise ValueError(f"Invalid JSON file: {e}")

    def extract_pattern_knowledge(self, pattern_data: Dict) -> PatternKnowledge:
        """Extract comprehensive knowledge about pattern subsequences using LLM"""
        pattern_id = pattern_data['pattern_id']
        pattern = pattern_data['pattern']
        pattern_type = pattern_data['type']
        
        self.logger.info(f"Extracting knowledge for pattern {pattern_id} (type: {pattern_type})")
        
        prompt = self._build_pattern_analysis_prompt(pattern_data)
        
        try:
            response = self.llm_agent.perform_query(
                messages=[
                    {
                        "role": "system", 
                        "content": "You are a malware detection expert specializing in analyzing API call patterns and extracting security knowledge. Always respond in English with structured analysis."
                    },
                    {
                        "role": "user", 
                        "content": prompt
                    }
                ],
                response_format={"type": "json_object"}
            )
            
            analysis = json.loads(response)
            
            # Precompute pattern embedding
            pattern_text = ' '.join(pattern)
            pattern_embedding = self._get_embedding(pattern_text)
            
            return PatternKnowledge(
                pattern_id=pattern_id,
                pattern=pattern,
                pattern_type=pattern_type,
                support=pattern_data['support'],
                coverage=pattern_data['coverage'],
                pattern_embedding=pattern_embedding,
                semantic_summary=analysis.get('semantic_summary', f"action intention sequence: {' -> '.join(pattern)}"),
                security_assessment=analysis.get('security_assessment', 'Requires further analysis'),
                typical_scenarios=analysis.get('typical_scenarios', []),
                benign_characteristics=analysis.get('benign_characteristics', []),
                malware_characteristics=analysis.get('malware_characteristics', []),
                distinction_rules=analysis.get('distinction_rules', []),
                context_indicators=analysis.get('context_indicators', {})
            )
            
        except Exception as e:
            self.logger.error(f"Failed to extract knowledge for pattern {pattern_id}: {e}")
            # Still precompute pattern embedding even on error
            pattern_text = ' '.join(pattern)
            pattern_embedding = self._get_embedding(pattern_text)
            
            return PatternKnowledge(
                pattern_id=pattern_id,
                pattern=pattern,
                pattern_type=pattern_type,
                support=pattern_data['support'],
                coverage=pattern_data['coverage'],
                pattern_embedding=pattern_embedding,
                semantic_summary=f"action intention sequence: {' -> '.join(pattern)}",
                security_assessment="Requires further analysis",
                typical_scenarios=[],
                benign_characteristics=[],
                malware_characteristics=[],
                distinction_rules=[],
                context_indicators={}
            )

    def extract_case_knowledge(self, case_data: Dict, label: str, pattern_id: int) -> CaseKnowledge:
        """Extract detailed case knowledge using LLM"""
        sequence_id = case_data['sequence_id']
        filename = case_data['filename']
        case_action_sequence = case_data['api_sequence']
        code_context = case_data['code_context']
        
        features = self._extract_case_features(case_data)
        
        context_embedding = self._get_embedding(code_context)
        
        # Generate action sequence embedding
        action_sequence_list = [api.get('id', '') for api in case_action_sequence if api.get('id')]
        action_sequence_text = ' '.join(action_sequence_list) if action_sequence_list else ""
        action_sequence_embedding = self._get_embedding(action_sequence_text) if action_sequence_text else np.zeros(self.llm_agent.dimension, dtype=np.float32)
        
        case_insights = self._extract_case_insights(case_data, label)
        
        return CaseKnowledge(
            sequence_id=sequence_id,
            filename=filename,
            label=label,
            pattern_id=pattern_id,
            case_action_sequence=case_action_sequence,
            code_context=code_context,
            extracted_features=features,
            similarity_embedding=context_embedding,
            action_sequence_embedding=action_sequence_embedding,
            case_summary=case_insights.get('case_summary', f"Code analysis for {filename}"),
            key_behaviors=case_insights.get('key_behaviors', []),
            risk_indicators=case_insights.get('risk_indicators', [])
        )

    def _extract_case_insights(self, case_data: Dict, label: str) -> Dict:
        """Use LLM to extract insights from individual cases"""
        code_context = case_data.get('code_context', '')
        filename = case_data.get('filename', '')
        
        truncated_code = code_context[:100000] + "..." if len(code_context) > 100000 else code_context
        
        prompt = self.prompt_manager.format_template(
            'case_analysis',
            FILENAME=filename,
            LABEL=label,
            CODE_CONTEXT=truncated_code
        )
        
        try:
            response = self.llm_agent.perform_query(
                messages=[
                    {
                        "role": "system", 
                        "content": "You are a code analysis expert. Analyze code snippets and extract key insights concisely. Always respond in English."
                    },
                    {
                        "role": "user", 
                        "content": prompt
                    }
                ],
                response_format={"type": "json_object"}
            )
            
            return json.loads(response)
            
        except Exception as e:
            self.logger.warning(f"Failed to extract case insights for {filename}: {e}")
            return {
                "case_summary": f"Code analysis for {filename}",
                "key_behaviors": [],
                "risk_indicators": []
            }

    def build_knowledge_base(self, json_file_path: str, resume: bool = True):
        """Build comprehensive RAG knowledge base from pattern data
        
        Args:
            json_file_path: Path to pattern data JSON file
            resume: If True, try to resume from previous checkpoint
        """
        self.logger.info("Starting to build RAG knowledge base...")
        checkpoint_dir = os.path.join(self.config.OUTPUT_KB_DIR, "checkpoints")
        os.makedirs(checkpoint_dir, exist_ok=True)
        checkpoint_file = os.path.join(checkpoint_dir, "build_progress.pkl")
        
        processed_patterns = set()
        if resume and os.path.exists(checkpoint_file):
            try:
                self.logger.info(f"Found checkpoint file. Attempting to resume from checkpoint...")
                with open(checkpoint_file, 'rb') as f:
                    checkpoint_data = pickle.load(f)
                    self.pattern_knowledge = checkpoint_data.get('pattern_knowledge', {})
                    self.case_knowledge = checkpoint_data.get('case_knowledge', {})
                    self.pattern_to_cases = checkpoint_data.get('pattern_to_cases', {})
                    self.pattern_to_pattern_ids = checkpoint_data.get('pattern_to_pattern_ids', {})
                    processed_patterns = checkpoint_data.get('processed_patterns', set())
                self.logger.info(f"Successfully loaded checkpoint. Already processed {len(processed_patterns)} patterns.")
            except Exception as e:
                self.logger.warning(f"Failed to load checkpoint: {e}. Starting from scratch.")
                processed_patterns = set()
        
        data = self.load_pattern_data(json_file_path)
        patterns = data['patterns']
        
        self.logger.info(f"Loaded {len(patterns)} patterns")
        
        if not self.pattern_to_pattern_ids:
            self.pattern_to_pattern_ids = {}
        
        patterns_to_process = [p for p in patterns if p['pattern_id'] not in processed_patterns]
        self.logger.info(f"Found {len(patterns_to_process)} patterns to process")
        
        if self.config.PARALLEL_ENABLED and patterns_to_process:
            self._build_knowledge_base_parallel(patterns_to_process, checkpoint_file, processed_patterns)
        else:
            self._build_knowledge_base_sequential(patterns_to_process, checkpoint_file, processed_patterns)
        
        self._build_vector_indices()
        
        if os.path.exists(checkpoint_file):
            os.remove(checkpoint_file)
            
        self.logger.info("RAG knowledge base construction completed!")
        self.logger.info(f"Statistics: {self._get_mapping_stats()}")
        self.logger.info(f"Pattern subsequences: {len(self.pattern_to_pattern_ids)}")

    def _build_knowledge_base_sequential(self, patterns_to_process, checkpoint_file, processed_patterns):
        """Sequential processing of patterns to build knowledge base"""
        self.logger.info("Using sequential processing mode")
        
        for i, pattern_data in enumerate(patterns_to_process):
            pattern_id = pattern_data['pattern_id']
            pattern_type = pattern_data['type']
            pattern_subsequence = pattern_data['pattern']
            
            self.logger.info(f"Processing pattern {pattern_id} ({i+1}/{len(patterns_to_process)}) - Type: {pattern_type}")
            
            try:
                self.pattern_to_cases[pattern_id] = {"benign": [], "malware": []}
                
                pattern_key = tuple(pattern_subsequence)
                if pattern_key not in self.pattern_to_pattern_ids:
                    self.pattern_to_pattern_ids[pattern_key] = []
                self.pattern_to_pattern_ids[pattern_key].append(pattern_id)
                
                pattern_knowledge = self.extract_pattern_knowledge(pattern_data)
                self.pattern_knowledge[pattern_id] = pattern_knowledge
                
                benign_cases = pattern_data.get('benign_cases', [])
                self.logger.info(f"  Processing {len(benign_cases)} benign cases")
                for case_data in benign_cases:
                    case_knowledge = self.extract_case_knowledge(case_data, 'benign', pattern_id)
                    self.case_knowledge[case_knowledge.sequence_id] = case_knowledge
                    self.pattern_to_cases[pattern_id]["benign"].append(case_knowledge.sequence_id)
                
                malware_cases = pattern_data.get('malware_cases', [])
                self.logger.info(f"  Processing {len(malware_cases)} malware cases")
                for case_data in malware_cases:
                    case_knowledge = self.extract_case_knowledge(case_data, 'malware', pattern_id)
                    self.case_knowledge[case_knowledge.sequence_id] = case_knowledge
                    self.pattern_to_cases[pattern_id]["malware"].append(case_knowledge.sequence_id)
                
                processed_patterns.add(pattern_id)
                
                self._save_checkpoint(checkpoint_file, processed_patterns)
                
            except Exception as e:
                self.logger.error(f"Error processing pattern {pattern_id}: {e}")
                self.logger.info("Saving checkpoint before exiting...")
                self._save_checkpoint(checkpoint_file, processed_patterns)
                raise

    def _build_knowledge_base_parallel(self, patterns_to_process, checkpoint_file, processed_patterns):
        """Parallel processing of patterns to build knowledge base"""
        self.logger.info(f"Using parallel processing mode with {self.config.PARALLEL_PROCESSES} processes")
        
        manager = multiprocessing.Manager()
        self.lock = manager.Lock()
        
        with ProcessPoolExecutor(max_workers=self.config.PARALLEL_PROCESSES) as executor:
            future_to_pattern = {}
            for pattern_data in patterns_to_process:
                future = executor.submit(
                    process_pattern_standalone, 
                    pattern_data,
                    self.config.PROMPTS_DIR
                )
                future_to_pattern[future] = pattern_data['pattern_id']
            
            for future in tqdm.tqdm(as_completed(future_to_pattern), total=len(future_to_pattern), desc="Processing patterns"):
                pattern_id = future_to_pattern[future]
                try:
                    result = future.result()
                    if result:
                        pattern_knowledge, case_knowledge_list, pattern_cases = result
                        
                        with self.lock:
                            self.pattern_knowledge[pattern_id] = pattern_knowledge
                            
                            for case_knowledge in case_knowledge_list:
                                self.case_knowledge[case_knowledge.sequence_id] = case_knowledge
                            
                            self.pattern_to_cases[pattern_id] = pattern_cases
                            
                            pattern_key = tuple(pattern_knowledge.pattern)
                            if pattern_key not in self.pattern_to_pattern_ids:
                                self.pattern_to_pattern_ids[pattern_key] = []
                            if pattern_id not in self.pattern_to_pattern_ids[pattern_key]:
                                self.pattern_to_pattern_ids[pattern_key].append(pattern_id)
                            
                            processed_patterns.add(pattern_id)
                            
                            self._save_checkpoint(checkpoint_file, processed_patterns)
                        
                        self.logger.info(f"Successfully processed pattern {pattern_id}")
                    else:
                        self.logger.warning(f"Failed to process pattern {pattern_id}")
                        
                except Exception as e:
                    self.logger.error(f"Error processing pattern {pattern_id}: {e}")
        
        manager.shutdown()

    def _build_vector_indices(self):
        """Build FAISS vector indices for pattern and case similarity search"""
        self.logger.info("Building vector indices for similarity search...")
        
        if self.pattern_knowledge:
            pattern_texts = []
            pattern_ids = []
            
            for pid, knowledge in self.pattern_knowledge.items():
                text = f"{' '.join(knowledge.pattern)} {knowledge.semantic_summary}"
                pattern_texts.append(text)
                pattern_ids.append(pid)
            
            pattern_embeddings_list = []
            for text in pattern_texts:
                embedding = self._get_embedding(text)
                pattern_embeddings_list.append(embedding)
            
            if pattern_embeddings_list:
                pattern_embeddings = np.vstack(pattern_embeddings_list)
                self.pattern_index = faiss.IndexFlatIP(pattern_embeddings.shape[1])
                faiss.normalize_L2(pattern_embeddings)
                self.pattern_index.add(pattern_embeddings.astype('float32'))
                self.pattern_embeddings = {pid: emb for pid, emb in zip(pattern_ids, pattern_embeddings)}
                self.logger.info(f"Built pattern index with {len(pattern_texts)} patterns")
        
        if self.case_knowledge:
            case_embeddings_list = []
            case_ids = []
            
            for cid, knowledge in self.case_knowledge.items():
                case_embeddings_list.append(knowledge.similarity_embedding)
                case_ids.append(cid)
            
            case_embeddings_array = np.vstack(case_embeddings_list)
            self.case_index = faiss.IndexFlatIP(case_embeddings_array.shape[1])
            faiss.normalize_L2(case_embeddings_array)
            self.case_index.add(case_embeddings_array.astype('float32'))
            self.case_embeddings = {cid: emb for cid, emb in zip(case_ids, case_embeddings_list)}
            self.logger.info(f"Built case index with {len(case_embeddings_list)} cases")

    def save_knowledge_base(self, save_dir: str):
        """Save complete knowledge base to directory"""
        os.makedirs(save_dir, exist_ok=True)
        
        self.logger.info(f"Saving knowledge base to {save_dir}")
        
        with open(os.path.join(save_dir, 'pattern_knowledge.pkl'), 'wb') as f:
            pickle.dump(self.pattern_knowledge, f)
        
        with open(os.path.join(save_dir, 'case_knowledge.pkl'), 'wb') as f:
            pickle.dump(self.case_knowledge, f)
        
        if self.pattern_index:
            faiss.write_index(self.pattern_index, os.path.join(save_dir, 'pattern_index.faiss'))
        
        if self.case_index:
            faiss.write_index(self.case_index, os.path.join(save_dir, 'case_index.faiss'))
        
        with open(os.path.join(save_dir, 'embeddings_and_mappings.pkl'), 'wb') as f:
            pickle.dump({
                'pattern_embeddings': self.pattern_embeddings,
                'case_embeddings': self.case_embeddings,
                'pattern_to_cases': self.pattern_to_cases,
                'pattern_to_pattern_ids': self.pattern_to_pattern_ids
            }, f)
        
        metadata = {
            'total_patterns': len(self.pattern_knowledge),
            'total_cases': len(self.case_knowledge),
            'embedding_dimension': self.llm_agent.dimension,
            'embedding_model': self.llm_agent.embedding_model,
            'embedding_backend': self.llm_agent.config.get('embedding_backend', 'openai'),
            'pattern_types': {ptype: sum(1 for p in self.pattern_knowledge.values() if p.pattern_type == ptype) 
                            for ptype in ['pure_benign_only', 'pure_malware_only', 'distinction_benign_biased', 'distinction_malware_biased']},
            'case_labels': {'benign': sum(1 for c in self.case_knowledge.values() if c.label == 'benign'),
                          'malware': sum(1 for c in self.case_knowledge.values() if c.label == 'malware')}
        }
        
        with open(os.path.join(save_dir, 'metadata.json'), 'w') as f:
            json.dump(metadata, f, indent=2)
        
        self.logger.info(f"Knowledge base successfully saved to {save_dir}")

    def _get_mapping_stats(self) -> str:
        """Get pattern-case mapping statistics"""
        total_patterns = len(self.pattern_to_cases)
        total_benign = sum(len(cases["benign"]) for cases in self.pattern_to_cases.values())
        total_malware = sum(len(cases["malware"]) for cases in self.pattern_to_cases.values())
        
        return f"Patterns: {total_patterns}, Benign cases: {total_benign}, Malware cases: {total_malware}"

    def get_statistics(self) -> Dict:
        """Get comprehensive knowledge base statistics"""
        pattern_types = defaultdict(int)
        for knowledge in self.pattern_knowledge.values():
            pattern_types[knowledge.pattern_type] += 1
        
        case_labels = defaultdict(int)
        for knowledge in self.case_knowledge.values():
            case_labels[knowledge.label] += 1
        
        return {
            "total_patterns": len(self.pattern_knowledge),
            "pattern_types": dict(pattern_types),
            "total_cases": len(self.case_knowledge),
            "case_labels": dict(case_labels),
            "mapping_stats": self._get_mapping_stats()
        }

    def _save_checkpoint(self, checkpoint_file: str, processed_patterns: set):
        """Save current progress to checkpoint file"""
        checkpoint_data = {
            'pattern_knowledge': self.pattern_knowledge,
            'case_knowledge': self.case_knowledge,
            'pattern_to_cases': self.pattern_to_cases,
            'pattern_to_pattern_ids': self.pattern_to_pattern_ids,
            'processed_patterns': processed_patterns
        }
        
        with open(checkpoint_file, 'wb') as f:
            pickle.dump(checkpoint_data, f)
        
        self.logger.info(f"Checkpoint saved. Processed {len(processed_patterns)} patterns so far.")

    def find_matching_patterns(self, input_sequence: List[str]) -> List[Tuple[int, int]]:
        """
        Find all patterns that match the input sequence (exact subsequence matching)
        
        Args:
            input_sequence: Input API call sequence to match against patterns
            
        Returns:
            List of (pattern_id, match_length) tuples, sorted by match_length descending
        """
        matching_patterns = []
        
        input_tuple = tuple(input_sequence)
        
        for pattern_subsequence, pattern_ids in self.pattern_to_pattern_ids.items():
            if self._is_subsequence(pattern_subsequence, input_tuple) or self._is_subsequence(input_tuple, pattern_subsequence):
                match_length = min(len(pattern_subsequence), len(input_tuple))
                for pattern_id in pattern_ids:
                    matching_patterns.append((pattern_id, match_length))
        
        matching_patterns.sort(key=lambda x: x[1], reverse=True)
        
        return matching_patterns
    
    def _is_subsequence(self, pattern: Tuple, sequence: Tuple) -> bool:
        """Check if pattern is a subsequence of sequence"""
        if len(pattern) > len(sequence):
            return False
        
        pattern_idx = 0
        for seq_item in sequence:
            if pattern_idx < len(pattern) and seq_item == pattern[pattern_idx]:
                pattern_idx += 1
        
        return pattern_idx == len(pattern)

def process_pattern_standalone(pattern_data, prompts_dir):

    pattern_id = pattern_data['pattern_id']
    pattern_type = pattern_data['type']
    
    try:
        local_llm_agent = LLMAgent()
        
        local_prompt_manager = PromptManager(prompts_dir)
        
        pattern = pattern_data['pattern']
        
        prompt = build_pattern_analysis_prompt(pattern_data, local_prompt_manager)
        
        response = local_llm_agent.perform_query(
            messages=[
                {
                    "role": "system", 
                    "content": "You are a malware detection expert specializing in analyzing API call patterns and extracting security knowledge. Always respond in English with structured analysis."
                },
                {
                    "role": "user", 
                    "content": prompt
                }
            ],
            response_format={"type": "json_object"}
        )
        
        analysis = json.loads(response)
        
        # Generate pattern embedding
        pattern_text = ' '.join(pattern)
        pattern_embedding = local_llm_agent.generate_embedding(pattern_text)
        
        pattern_knowledge = PatternKnowledge(
            pattern_id=pattern_id,
            pattern=pattern,
            pattern_type=pattern_type,
            support=pattern_data['support'],
            coverage=pattern_data['coverage'],
            pattern_embedding=pattern_embedding,
            semantic_summary=analysis.get('semantic_summary', f"Pattern subsequence: {' -> '.join(pattern)}"),
            security_assessment=analysis.get('security_assessment', 'Requires further analysis'),
            typical_scenarios=analysis.get('typical_scenarios', []),
            benign_characteristics=analysis.get('benign_characteristics', []),
            malware_characteristics=analysis.get('malware_characteristics', []),
            distinction_rules=analysis.get('distinction_rules', []),
            context_indicators=analysis.get('context_indicators', {})
        )
        
        case_knowledge_list = []
        pattern_cases = {"benign": [], "malware": []}
        
        benign_cases = pattern_data.get('benign_cases', [])
        malware_cases = pattern_data.get('malware_cases', [])
        
        all_cases = []
        for case_data in benign_cases:
            all_cases.append((case_data, 'benign', pattern_id))
        for case_data in malware_cases:
            all_cases.append((case_data, 'malware', pattern_id))
            
        from concurrent.futures import ThreadPoolExecutor
        
        with ThreadPoolExecutor(max_workers=10) as executor:
            future_to_case = {
                executor.submit(extract_case_knowledge_standalone, case_data, label, pattern_id): 
                (case_data['sequence_id'], label) 
                for case_data, label, _ in all_cases
            }
            
            for future in as_completed(future_to_case):
                sequence_id, label = future_to_case[future]
                try:
                    case_knowledge = future.result()
                    case_knowledge_list.append(case_knowledge)
                    pattern_cases[label].append(sequence_id)
                except Exception as e:
                    print(f"Error processing case {sequence_id}: {e}")
        
        return pattern_knowledge, case_knowledge_list, pattern_cases
        
    except Exception as e:
        print(f"Error processing pattern {pattern_id}: {e}")
        import traceback
        traceback.print_exc()
        return None

def extract_case_knowledge_standalone(case_data, label, pattern_id):
    """Independent case processing function to avoid serialization issues"""
    sequence_id = case_data['sequence_id']
    filename = case_data['filename']
    case_action_sequence = case_data['api_sequence']
    code_context = case_data['code_context']
    
    local_llm_agent = LLMAgent()
    
    features = extract_case_features(case_data)
    
    try:
        context_embedding = local_llm_agent.generate_embedding(code_context)
    except Exception as e:
        print(f"Failed to get context embedding for case {sequence_id}: {e}")
        context_embedding = np.zeros(3072, dtype=np.float32)
    
    # Generate action sequence embedding
    action_sequence_list = [api.get('id', '') for api in case_action_sequence if api.get('id')]
    action_sequence_text = ' '.join(action_sequence_list) if action_sequence_list else ""
    
    if action_sequence_text:
        try:
            action_sequence_embedding = local_llm_agent.generate_embedding(action_sequence_text)
        except Exception as e:
            print(f"Failed to get action sequence embedding for case {sequence_id}: {e}")
            action_sequence_embedding = np.zeros(3072, dtype=np.float32)
    else:
        action_sequence_embedding = np.zeros(3072, dtype=np.float32)
    
    truncated_code = code_context[:100000] + "..." if len(code_context) > 100000 else code_context
    
    local_prompt_manager = PromptManager(str(PyGuardConfig.PROMPTS_DIR / "rag_prompts"))
    
    prompt = local_prompt_manager.format_template(
        'case_analysis',
        FILENAME=filename,
        LABEL=label,
        CODE_CONTEXT=truncated_code
    )
    
    try:
        response = local_llm_agent.perform_query(
            messages=[
                {
                    "role": "system", 
                    "content": "You are a code analysis expert. Analyze code snippets and extract key insights concisely. Always respond in English."
                },
                {
                    "role": "user", 
                    "content": prompt
                }
            ],
            response_format={"type": "json_object"}
        )
        
        case_insights = json.loads(response)
    except Exception as e:
        print(f"Failed to extract case insights for {filename}: {e}")
        case_insights = {
            "case_summary": f"Code analysis for {filename}",
            "key_behaviors": [],
            "risk_indicators": []
        }
    
    return CaseKnowledge(
        sequence_id=sequence_id,
        filename=filename,
        label=label,
        pattern_id=pattern_id,
        case_action_sequence=case_action_sequence,
        code_context=code_context,
        extracted_features=features,
        similarity_embedding=context_embedding,
        action_sequence_embedding=action_sequence_embedding,
        case_summary=case_insights.get('case_summary', f"Code analysis for {filename}"),
        key_behaviors=case_insights.get('key_behaviors', []),
        risk_indicators=case_insights.get('risk_indicators', [])
    )

def extract_case_features(case_data: Dict) -> Dict:
    """Extract structured features from case data"""
    code_context = case_data.get('code_context', '')
    
    features = {
        'action_count': len(case_data.get('api_sequence', [])),
        'unique_actions': len(set(api['id'] for api in case_data.get('api_sequence', []))),
        'file_operations': count_api_category(case_data, 'file_operations'),
        'network_operations': count_api_category(case_data, 'basic_network_operations'),
        'system_operations': count_api_category(case_data, 'system_operations'),
        'stealth_operations': count_api_category(case_data, 'persistence_stealth'),
        'has_temp_dir': 'temp' in code_context.lower(),
        'has_hardcoded_ip': has_hardcoded_ip(code_context),
        'code_length': len(code_context),
        'error_handling': any(term in code_context for term in ['try', 'except', 'catch']),
        'uses_system_paths': any(path in code_context.lower() 
                               for path in ['/system/', '/windows/', '/usr/bin/', 'system32']),
        'has_encryption': any(term in code_context.lower() 
                            for term in ['encrypt', 'decrypt', 'cipher', 'crypto']),
        'has_network_urls': any(term in code_context.lower() 
                              for term in ['http://', 'https://', 'ftp://']),
        'has_file_manipulation': any(term in code_context.lower() 
                                   for term in ['remove', 'delete', 'unlink', 'rmdir'])
    }
    return features

def count_api_category(case_data: Dict, category: str) -> int:
    """Count API calls in specific category"""
    count = 0
    for api in case_data.get('api_sequence', []):
        if api.get('first_id') == category:
            count += 1
    return count

def has_hardcoded_ip(code: str) -> bool:
    """Detect hardcoded IP addresses in code"""
    import re
    ip_pattern = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
    return bool(re.search(ip_pattern, code))

def build_pattern_analysis_prompt(pattern_data: Dict, prompt_manager: PromptManager) -> str:
    """Build comprehensive pattern analysis prompt based on pattern type"""
    pattern = pattern_data['pattern']
    pattern_type = pattern_data['type']
    support = pattern_data['support']
    coverage = pattern_data['coverage']
    
    benign_cases = pattern_data.get('benign_cases', [])
    malware_cases = pattern_data.get('malware_cases', [])
    
    max_samples = 10
    benign_samples = benign_cases[:max_samples]
    malware_samples = malware_cases[:max_samples]
    
    max_code_length = 200
    
    benign_examples = ""
    for i, case in enumerate(benign_samples):
        code_snippet = case.get('code_context', '')[:max_code_length]
        benign_examples += f"""
Benign Example {i+1}:
File: {case.get('filename', 'unknown')}
Code: {code_snippet}...

"""
    
    malware_examples = ""
    for i, case in enumerate(malware_samples):
        code_snippet = case.get('code_context', '')[:max_code_length]
        malware_examples += f"""
Malware Example {i+1}:
File: {case.get('filename', 'unknown')}
Code: {code_snippet}...

"""
    
    case_stats = f"""
Pattern Statistics:
- Total benign cases: {len(benign_cases)}
- Total malware cases: {len(malware_cases)}
- Showing {len(benign_samples)} benign and {len(malware_samples)} malware examples
"""
    
    if pattern_type in ['pure_benign_only', 'pure_malware_only']:
        pattern_purity = pattern_type.split('_')[1].upper()
        analysis_instructions = prompt_manager.format_template(
            'pure_pattern_instructions',
            PATTERN_PURITY=pattern_purity
        )
    else:
        analysis_instructions = prompt_manager.format_template(
            'distinction_pattern_instructions',
            PATTERN_TYPE=pattern_type
        )
    
    prompt = prompt_manager.format_template(
        'pattern_analysis',
        PATTERN_SUBSEQUENCE=' -> '.join(pattern),
        PATTERN_TYPE=pattern_type,
        SUPPORT=support,
        COVERAGE=json.dumps(coverage),
        CASE_STATISTICS=case_stats,
        BENIGN_EXAMPLES=benign_examples,
        MALWARE_EXAMPLES=malware_examples,
        ANALYSIS_TYPE_SPECIFIC_INSTRUCTIONS=analysis_instructions
    )
    
    return prompt

def main():
    """Main function for building RAG knowledge base with predefined paths"""
    parser = argparse.ArgumentParser(description='Build RAG knowledge base')
    parser.add_argument('--processes', type=int, default=Config.PARALLEL_PROCESSES, 
                        help=f'Number of parallel processes (default: {Config.PARALLEL_PROCESSES})')
    parser.add_argument('--no-parallel', action='store_true', 
                        help='Disable parallel processing, use sequential processing')
    parser.add_argument('--input', type=str, default=Config.INPUT_JSON_PATH,
                        help=f'Input JSON file path (default: {Config.INPUT_JSON_PATH})')
    parser.add_argument('--output', type=str, default=Config.OUTPUT_KB_DIR,
                        help=f'Output knowledge base directory (default: {Config.OUTPUT_KB_DIR})')
    
    args = parser.parse_args()
    
    Config.PARALLEL_PROCESSES = args.processes
    Config.PARALLEL_ENABLED = not args.no_parallel
    Config.INPUT_JSON_PATH = args.input
    Config.OUTPUT_KB_DIR = args.output
    
    resume = True

    builder = RAGKnowledgeBuilder()
    
    print("=== Building RAG Knowledge Base ===")
    print(f"Input file: {Config.INPUT_JSON_PATH}")
    print(f"Output directory: {Config.OUTPUT_KB_DIR}")
    print(f"Prompts directory: {Config.PROMPTS_DIR}")
    print(f"Embedding model: {builder.llm_agent.embedding_model}")
    print(f"Resume from checkpoint: {resume}")
    print(f"Parallel processing: {Config.PARALLEL_ENABLED} with {Config.PARALLEL_PROCESSES} processes")
    
    if not os.path.exists(Config.INPUT_JSON_PATH):
        print(f"Error: Input file {Config.INPUT_JSON_PATH} does not exist")
        print("Please modify Config.INPUT_JSON_PATH in the code to point to your JSON file")
        return
    
    if not os.path.exists(Config.PROMPTS_DIR):
        print(f"Error: Prompts directory {Config.PROMPTS_DIR} does not exist")
        print("Please ensure the prompts directory exists and contains the required prompt files")
        return
    
    try:
        start_time = time.time()
        builder.build_knowledge_base(Config.INPUT_JSON_PATH, resume=resume)
        end_time = time.time()
        
        builder.save_knowledge_base(Config.OUTPUT_KB_DIR)
        
        stats = builder.get_statistics()
        print("\n=== Knowledge Base Statistics ===")
        for key, value in stats.items():
            print(f"{key}: {value}")
        
        print(f"\nKnowledge base successfully built and saved to: {Config.OUTPUT_KB_DIR}")
        print(f"Total processing time: {end_time - start_time:.2f} seconds")
        
    except Exception as e:
        print(f"Error building knowledge base: {e}")
        import traceback
        traceback.print_exc()
        print("\nYou can resume from the last checkpoint by running the script again.")


if __name__ == "__main__":
    main()