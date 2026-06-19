"""Package Understanding Engine - Global Package Context Analysis

Core: File List + Content Overviews -> Package Global Understanding
Purpose: Build holistic package context to reduce false positives in slice-level detection
"""

import json
from pathlib import Path
from typing import List, Dict, Any, Optional
from dataclasses import dataclass

from utils.llm_client import LLMAgent
from configs.config import PyGuardConfig


@dataclass
class PackageUnderstanding:
    """Package-level understanding output"""
    package_name: str
    version: str
    package_purpose: str
    package_features: str


class PackageUnderstandingEngine:
    """Base class defining standard interface"""

    def understand(
        self, 
        package_name: str,
        version: str,
        file_summaries: List[Dict[str, str]]
    ) -> PackageUnderstanding:
        raise NotImplementedError("Subclass must implement understand()")


class LLMBasedPackageUnderstanding(PackageUnderstandingEngine):
    """LLM-based package understanding implementation"""

    def __init__(self):
        self.llm_agent = LLMAgent()
        self.understanding_prompt = self._load_understanding_prompt()


    def _load_understanding_prompt(self) -> str:
        prompt_path = PyGuardConfig.get_prompt_by_name("package_understanding")
        if not prompt_path.exists():
            raise FileNotFoundError(f"Package understanding prompt not found: {prompt_path}")
        return prompt_path.read_text(encoding='utf-8')


    def _truncate_file_summaries(
        self, 
        file_summaries: List[Dict[str, str]], 
        max_tokens: int = None
    ) -> List[Dict[str, str]]:
        """Truncate file summaries to fit within max_tokens limit (default 20k)"""
        if max_tokens is None:
            max_tokens = PyGuardConfig.PACKAGE_UNDERSTANDING_MAX_TOKENS
        
        # First, prepare full file context to check total tokens
        file_context = self._prepare_file_context(file_summaries)
        total_tokens = self.llm_agent.count_tokens(file_context)
        
        print(f"[Token Info] File content total: {total_tokens} tokens (limit: {max_tokens})")
        
        # If within limit, return all files
        if total_tokens <= max_tokens:
            print(f"[Token Info] Within limit, using all {len(file_summaries)} files")
            return file_summaries
        
        # If exceeds limit, truncate by removing files from the end
        print(f"[Token Warning] Exceeds limit, truncating files...")
        truncated_summaries = []
        current_tokens = 0
        
        for file_info in file_summaries:
            file_path = file_info.get('file_path', 'unknown')
            content = file_info.get('content_overview', '')
            filename = Path(file_path).name
            
            # Format file entry
            file_entry = f"File {len(truncated_summaries) + 1}: {filename}\n```\n{content}\n```"
            entry_tokens = self.llm_agent.count_tokens(file_entry)
            
            # Check if adding this file would exceed limit
            if current_tokens + entry_tokens > max_tokens:
                print(f"[Token Limit] Stopping at {len(truncated_summaries)}/{len(file_summaries)} files")
                break
            
            truncated_summaries.append(file_info)
            current_tokens += entry_tokens
        
        return truncated_summaries
    
    
    def _prepare_file_context(self, file_summaries: List[Dict[str, str]]) -> str:
        """Prepare file context string from file summaries"""
        context_parts = []
        for idx, file_info in enumerate(file_summaries, 1):
            file_path = file_info.get('file_path', 'unknown')
            content = file_info.get('content_overview', '')
            filename = Path(file_path).name
            context_parts.append(f"File {idx}: {filename}\n```\n{content}\n```")
        return "\n\n".join(context_parts)


    def _parse_llm_response(self, response: str, package_name: str, version: str) -> PackageUnderstanding:
        try:
            data = json.loads(response)
            understanding = data.get("package_understanding", {})
            if not understanding or not understanding.get("purpose"):
                return PackageUnderstanding(
                    package_name=package_name,
                    version=version,
                    package_purpose="This package does not provide any readme or documentation files",
                    package_features="This package does not provide any readme or documentation files"
                )
            return PackageUnderstanding(
                package_name=package_name,
                version=version,
                package_purpose=understanding.get("purpose", "This package does not provide any readme or documentation files"),
                package_features=understanding.get("features", "This package does not provide any readme or documentation files")
            )
        except json.JSONDecodeError as e:
            print(f"Failed to parse LLM response: {e}")
            return PackageUnderstanding(
                package_name=package_name,
                version=version,
                package_purpose="This package does not provide any readme or documentation files",
                package_features="This package does not provide any readme or documentation files"
            )


    def understand(
        self, 
        package_name: str,
        version: str,
        file_summaries: List[Dict[str, str]]
    ) -> PackageUnderstanding:
        try:
            if not file_summaries:
                return PackageUnderstanding(
                    package_name=package_name,
                    version=version,
                    package_purpose="This package does not provide any readme or documentation files",
                    package_features="This package does not provide any readme or documentation files"
                )
            
            # Step 1: Truncate file summaries to fit within token limit
            truncated_summaries = self._truncate_file_summaries(file_summaries)
            
            # Step 2: Prepare file context from truncated summaries
            file_context = self._prepare_file_context(truncated_summaries)
            
            # Step 3: Build final prompt
            prompt = self.understanding_prompt.format(
                package_name=package_name,
                file_context=file_context
            )
            
            messages = [{"role": "user", "content": prompt}]
            
            # Print raw LLM input
            print("\n" + "="*80)
            print("RAW LLM INPUT:")
            print("="*80)
            print(prompt)
            print("="*80 + "\n")
            
            response = self.llm_agent.perform_query(messages)
            if isinstance(response, dict) and 'response' in response:
                response = response['response']
            
            # Print raw LLM output
            print("\n" + "="*80)
            print("RAW LLM OUTPUT:")
            print("="*80)
            print(str(response))
            print("="*80 + "\n")
            
            understanding = self._parse_llm_response(str(response), package_name, version)
            return understanding
        except Exception as e:
            print(f"Package understanding failed: {e}")
            return PackageUnderstanding(
                package_name=package_name,
                version=version,
                package_purpose="This package does not provide any readme or documentation files",
                package_features="This package does not provide any readme or documentation files"
            )


class PackageUnderstandingManager:
    """Simple interface for package understanding"""

    def __init__(self, engine: Optional[PackageUnderstandingEngine] = None):
        self.engine = engine or LLMBasedPackageUnderstanding()


    def understand_package(
        self, 
        package_name: str,
        version: str,
        file_list: List[str],
        max_content_length: int = 500
    ) -> Dict[str, str]:
        """
        Analyze package from file list and return JSON dict.
        
        Args:
            package_name: Name of the package
            version: Version of the package
            file_list: List of file paths to analyze
            max_content_length: Max characters to read from each file
            
        Returns:
            Dict with keys: package_name, version, package_purpose, package_features
        """
        file_summaries = []
        for file_path in file_list:
            try:
                path = Path(file_path)
                if not path.exists() or not path.is_file():
                    continue
                content = path.read_text(encoding='utf-8', errors='ignore').strip()
                if not content:
                    continue
                if len(content) > max_content_length:
                    content = content[:max_content_length] + "\n... (truncated)"
                file_summaries.append({
                    'file_path': str(file_path),
                    'content_overview': content
                })
            except Exception as e:
                print(f"Warning: Could not read {file_path}: {e}")
                continue
        
        understanding = self.engine.understand(package_name, version, file_summaries)
        return {
            "package_name": understanding.package_name,
            "version": understanding.version,
            "package_purpose": understanding.package_purpose,
            "package_features": understanding.package_features
        }



# def main():
#     """Test package understanding with a real package"""
#     import json
    
#     manager = PackageUnderstandingManager()
#     understanding = manager.understand_package(
#         package_name="cjm-fasthtml-workflows",
#         version="0.0.1",
#         file_list=[
#             "/home/dev/MaliVerse/examples/adm3-1.8.0/README.md",
#         ]
#     )
    
#     print("=" * 80)
#     print("Package Understanding Result:")
#     print("=" * 80)
#     print(json.dumps(understanding, indent=2, ensure_ascii=False))
#     print("=" * 80)


# if __name__ == "__main__":
#     main()