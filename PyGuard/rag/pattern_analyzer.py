"""
RAG Pattern Analyzer for Malware Detection
Analyzes JSON files containing API sequence patterns using RAG knowledge base
"""

import json
import os
import sys
import logging
import multiprocessing
from pathlib import Path
from typing import Dict, List, Any, Tuple, Optional
import time


from .query_engine import RAGQueryEngine
from configs.config import PyGuardConfig

class PatternAnalyzerConfig:
    """Configuration class with modifiable parameters"""
    
    OUTPUT_DIR = str(PyGuardConfig.RAG_PATTERN_ANALYSIS_DIR)
    
    KB_DIR = "./database/rag_knowledge_base"
    
    MAX_PROCESSES = None
    
    FILES_PER_PROCESS = 5
    
    TOP_K_SIMILAR_CASES = 5
    
    LOG_LEVEL = logging.INFO
    
    SAVE_INTERMEDIATE = True

class PatternAnalyzer:
    """API sequence pattern analyzer using RAG for malware detection"""
    
    def __init__(self):
        """Initialize analyzer"""
        self.config = PatternAnalyzerConfig()
        
        logging.basicConfig(
            level=self.config.LOG_LEVEL,
            format='%(asctime)s - %(processName)s - %(levelname)s - %(message)s',
            handlers=[
                logging.StreamHandler(),
                logging.FileHandler(os.path.join(self.config.OUTPUT_DIR, "analysis.log"))
            ]
        )
        self.logger = logging.getLogger(__name__)
        
        self.rag_engine = None
        
        os.makedirs(self.config.OUTPUT_DIR, exist_ok=True)
        
        self.logger.info(f"PatternAnalyzer initialized with config: {vars(self.config)}")
    
    def analyze_all_files(self):
        """Analyze all JSON files in the specified directory"""
        json_files = []
        if os.path.exists(self.config.INPUT_DIR):
            for filename in os.listdir(self.config.INPUT_DIR):
                if filename.endswith('.json'):
                    json_files.append(os.path.join(self.config.INPUT_DIR, filename))
        
        self.logger.info(f"Found {len(json_files)} JSON files to analyze")
        
        num_processes = self.config.MAX_PROCESSES or multiprocessing.cpu_count()
        num_processes = min(num_processes, len(json_files))
        
        files_per_process = self.config.FILES_PER_PROCESS
        file_batches = [json_files[i:i+files_per_process] 
                       for i in range(0, len(json_files), files_per_process)]
        
        self.logger.info(f"Starting analysis with {len(file_batches)} batches across {num_processes} processes")
        
        start_time = time.time()
        with multiprocessing.Pool(processes=num_processes) as pool:
            results = pool.map(self._process_file_batch, file_batches)
        
        all_results = {}
        for batch_result in results:
            all_results.update(batch_result)
        
        summary_path = os.path.join(self.config.OUTPUT_DIR, "analysis_summary.json")
        with open(summary_path, 'w') as f:
            json.dump({
                "total_files": len(json_files),
                "analysis_time": time.time() - start_time,
                "results": all_results
            }, f, indent=2)
        
        self.logger.info(f"Analysis complete. Results saved to {summary_path}")
        
        print(f"\nAnalysis completed:")
        print(f"Total files analyzed: {len(json_files)}")
        print(f"Analysis time: {time.time() - start_time:.2f} seconds")
        print(f"\nDetailed results saved to: {summary_path}")
        
        return all_results
    
    def _process_file_batch(self, file_paths: List[str]) -> Dict[str, Dict]:
        """
        Process a batch of files (in a single process)
        
        Args:
            file_paths: List of JSON file paths to process
            
        Returns:
            Dictionary containing analysis results for each file
        """
        self.rag_engine = RAGQueryEngine()
        
        process_name = multiprocessing.current_process().name
        self.logger.info(f"Process {process_name} starting to analyze {len(file_paths)} files")
        
        results = {}
        for file_path in file_paths:
            try:
                filename = os.path.basename(file_path)
                self.logger.info(f"Process {process_name} analyzing {filename}")
                
                result = self.analyze_file(file_path)
                results[filename] = result
                
                if self.config.SAVE_INTERMEDIATE:
                    output_path = os.path.join(self.config.OUTPUT_DIR, f"{filename}_result.json")
                    with open(output_path, 'w') as f:
                        json.dump(result, f, indent=2)
                    
            except Exception as e:
                self.logger.error(f"Error processing {file_path}: {str(e)}", exc_info=True)
                results[os.path.basename(file_path)] = {"error": str(e)}
        
        return results
    
    def analyze_file(self, file_path: str) -> Dict[str, Any]:
        """
        Analyze a single JSON file
        
        Args:
            file_path: JSON file path
            
        Returns:
            Analysis result dictionary
        """
        with open(file_path, 'r') as f:
            data = json.load(f)
        
        results = []
        for item in data:
            try:
                mapped_sequence = item.get("pattern_analysis", {}).get("mapped_sequence", [])
                contextual_code = item.get("pattern_analysis", {}).get("contextual_code", "")
                original_code = item.get("original_code", "")
                
                if not contextual_code and original_code:
                    contextual_code = original_code
                
                api_sequence = [api.get("id") for api in mapped_sequence if api.get("id")]
                
                if not api_sequence:
                    self.logger.warning(f"No API sequence found in {os.path.basename(file_path)}")
                    continue
                
                detection_result = self.rag_engine.detect_malware(contextual_code, api_sequence)
                
                analysis_result = {
                    "file_path": item.get("file_path", ""),
                    "api_sequence": api_sequence,
                    "risk_level": detection_result.get("risk_level", "unknown"),
                    "confidence": detection_result.get("confidence", 0.0),
                    "reasoning": detection_result.get("reasoning", ""),
                    "rag_retrieval_info": detection_result.get("rag_retrieval_info", {})
                }
                
                results.append(analysis_result)
                
            except Exception as e:
                self.logger.error(f"Error analyzing item in {file_path}: {str(e)}")
                results.append({"error": str(e)})
        
        malicious_count = sum(1 for result in results if result.get("risk_level") == "malicious")
        benign_count = sum(1 for result in results if result.get("risk_level") == "benign")
        unknown_count = sum(1 for result in results if result.get("risk_level") not in ["malicious", "benign"])
        
        summary = {
            "filename": os.path.basename(file_path),
            "items_analyzed": len(results),
            "malicious_count": malicious_count,
            "benign_count": benign_count,
            "unknown_count": unknown_count,
            "analysis_results": results
        }
        
        self.logger.info(f"Analysis complete for {file_path}")
        self.logger.info(f"Results: Malicious: {malicious_count}, Benign: {benign_count}, Unknown: {unknown_count}")
        
        return summary

def main():
    """Main function"""
    analyzer = PatternAnalyzer()
    
    analyzer.analyze_all_files()

if __name__ == "__main__":
    main() 