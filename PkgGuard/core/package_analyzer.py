"""Package Analyzer - Unified Interface for Package Malice Detection

Core workflow:
1. Scan package directory with prioritized file ordering
2. For each file: Slice -> Model -> Detect
3. Save comprehensive analysis results

Supports: PyPI (Python) and NPM (JavaScript) packages
"""

import json
import logging
import os
from pathlib import Path
from typing import List, Dict, Any, Optional, Tuple
from dataclasses import dataclass, asdict
from datetime import datetime
from concurrent.futures import ProcessPoolExecutor, as_completed

from rag.knowledge_builder import PatternKnowledge, CaseKnowledge, PromptManager
from .code_slicer import CodeSlicer, SliceOutput
from .api_extractor import APISequenceExtractor, APIModelOutput
from .malice_detector import MaliceDetector, DetectionOutput
from .package_understanding import PackageUnderstandingManager, PackageUnderstandingEngine
from configs.config import PyGuardConfig


logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


@dataclass
class FileAnalysisResult:
    """Analysis result for a single file"""
    file_path: str
    file_type: str
    priority: str  # "high" or "normal"
    
    # Slicing result
    slices: List[Dict[str, Any]]
    slice_count: int
    
    # Per-slice analysis
    slice_analyses: List[Dict[str, Any]]
    
    # File-level summary
    is_malicious: bool
    max_confidence: float
    max_risk_level: str
    malicious_slice_count: int
    
    analysis_time: float
    error: Optional[str] = None


@dataclass
class PackageAnalysisResult:
    """Complete analysis result for a package"""
    package_path: str
    package_manager: str
    analysis_timestamp: str
    
    total_files_found: int
    total_files_analyzed: int
    high_priority_files: int
    
    file_results: List[FileAnalysisResult]
    
    # Package-level summary
    is_package_malicious: bool
    malicious_file_count: int
    max_risk_level: str
    total_analysis_time: float
    
    # Package-level understanding
    package_purpose: Optional[str] = None
    package_features: Optional[str] = None
    
    configuration: Dict[str, Any] = None


def _analyze_file_core(
    file_path: Path,
    priority: str,
    slicer: CodeSlicer,
    extractor: APISequenceExtractor,
    detector: MaliceDetector,
    package_name: Optional[str] = None,
    package_purpose: Optional[str] = None,
    package_features: Optional[str] = None
) -> FileAnalysisResult:
    """
    Core implementation that performs slice -> model -> detect for a single file.
    Separated from PackageAnalyzer instance to enable multiprocessing execution.
    """
    start_time = datetime.now()
    file_path = Path(file_path)

    try:
        logger.info(f"Analyzing [{priority}] {file_path.name}")

        # Check if file is empty - skip analysis if so
        try:
            file_content = file_path.read_text(encoding='utf-8', errors='ignore')
            if not file_content.strip():
                logger.info(f"Skipping empty file: {file_path.name}")
                return FileAnalysisResult(
                    file_path=str(file_path),
                    file_type=file_path.suffix,
                    priority=priority,
                    slices=[],
                    slice_count=0,
                    slice_analyses=[],
                    is_malicious=False,
                    max_confidence=0.0,
                    max_risk_level="benign",
                    malicious_slice_count=0,
                    analysis_time=(datetime.now() - start_time).total_seconds()
                )
        except Exception as e:
            logger.warning(f"Failed to read file {file_path.name}: {e}")
            # Continue with analysis anyway

        # Step 1: Code Slicing
        slice_output: SliceOutput = slicer.slice(str(file_path))
        slices = slice_output.slices

        if not slices:
            logger.warning(f"No slices extracted from {file_path.name}")
            return FileAnalysisResult(
                file_path=str(file_path),
                file_type=file_path.suffix,
                priority=priority,
                slices=[],
                slice_count=0,
                slice_analyses=[],
                is_malicious=False,
                max_confidence=0.0,
                max_risk_level="benign",
                malicious_slice_count=0,
                analysis_time=(datetime.now() - start_time).total_seconds()
            )

        # Step 2 & 3: For each slice, Model API + Detect
        slice_analyses = []
        malicious_count = 0
        max_confidence = 0.0
        max_risk = "benign"

        risk_order = {"benign": 0, "low": 1, "medium": 2, "high": 3, "unknown": 0}

        # Cost anatomy (measured 2026-09-21 on 991 analysed packages): every fragment
        # cost one API-modelling call (13k-char template) and one RAG-judge call (template
        # + 5 retrieved cases) — ~10k fixed tokens per call, so the bill tracks the NUMBER
        # of fragments, not their size (10.7 fragments/pkg -> 21.5 calls/pkg). Two knobs
        # (settings.detection_tools.pyguard_slicing): `batch_per_file` sends a file's
        # fragments as ONE context (-> 6.9 files/pkg = 13.9 calls), `skip_judge_on_empty`
        # drops the judge call when modelling found no API/action sequence (19% of slices).
        batch, skip_empty = _cost_knobs()
        n_fragments = len(slices)          # reported as slice_count even when batched
        if batch and len(slices) > 1:
            merged = "\n\n".join(
                f"# --- fragment {j + 1}/{len(slices)}: {s.get('purpose', '')[:60]} ---\n{s.get('code', '')}"
                for j, s in enumerate(slices) if str(s.get("code", "")).strip())
            slices = [{
                "code": merged,
                "purpose": "; ".join(dict.fromkeys(str(s.get("purpose", "")) for s in slices)),
                "slice_id": "+".join(str(s.get("slice_id", f"slice_{j}")) for j, s in enumerate(slices)),
                "file_path": slices[0].get("file_path"),
            }]

        for i, slice_item in enumerate(slices):
            code_context = slice_item.get("code", "")

            if not code_context.strip():
                continue

            # API Modeling
            api_output: APIModelOutput = extractor.extract(code_context)

            if api_output.error:
                # The modelling CALL failed (quota / auth / timeout / bad reply). Its empty
                # sequences are not evidence of harmlessness, so this slice is recorded as
                # an LLM-stage failure: `detect/pyguard_detector.py` counts a reasoning that
                # starts with "Detection failed" and refuses to let a benign conclusion
                # clear the static verdict. Never fold this into the empty-skip below.
                slice_analyses.append({
                    "slice_id": slice_item.get("slice_id", f"slice_{i}"),
                    "slice_purpose": slice_item.get("purpose", ""),
                    "code_snippet": code_context,
                    "api_sequence": [], "action_sequence": [],
                    "object_sequence": [], "intention_sequence": [],
                    "is_malicious": False, "confidence": 0.0, "risk_level": "unknown",
                    "matched_patterns": [],
                    "judged": False,
                    "extraction_error": api_output.error,
                    "llm_reasoning": f"Detection failed: API modeling failed ({api_output.error})",
                    "explanation": "", "recommendation": "",
                })
                continue

            if skip_empty and not api_output.action_sequence and not api_output.api_sequence:
                # Nothing to judge: no API or action was modelled out of this context.
                slice_analyses.append({
                    "slice_id": slice_item.get("slice_id", f"slice_{i}"),
                    "slice_purpose": slice_item.get("purpose", ""),
                    "code_snippet": code_context,
                    "api_sequence": [], "action_sequence": [],
                    "object_sequence": api_output.object_sequence,
                    "intention_sequence": api_output.intention_sequence,
                    "is_malicious": False, "confidence": 0.0, "risk_level": "unknown",
                    "matched_patterns": [],
                    # Unjudged, not benign. Skipping the judge saves the call; it does not
                    # produce evidence of innocence. A file was handed to the analyst
                    # because it carried detector evidence, so "the model saw no API here"
                    # means the modelling missed it, not that the code is safe. The bridge
                    # refuses to clear a package whose every slice is unjudged.
                    "judged": False,
                    "llm_reasoning": "no API/action sequence extracted; judge skipped",
                    "explanation": "", "recommendation": "",
                })
                continue

            # Malice Detection - build additional context
            context_dict = {
                "file_path": str(file_path),
                "slice_id": slice_item.get("slice_id", f"slice_{i}"),
                "api_sequence": api_output.api_sequence,
                "object_sequence": api_output.object_sequence,
                "intention_sequence": api_output.intention_sequence
            }

            # Add package-level understanding if available
            if package_name:
                context_dict["package_name"] = package_name
            if (
                package_purpose
                and package_purpose != "This package does not provide any readme or documentation files"
            ):
                context_dict["package_purpose"] = package_purpose
                context_dict["package_features"] = package_features

            detection_output: DetectionOutput = detector.detect(
                code_context=code_context,
                action_sequence=api_output.action_sequence,
                additional_context=context_dict
            )

            # Aggregate results
            if detection_output.is_malicious:
                malicious_count += 1

            if detection_output.confidence > max_confidence:
                max_confidence = detection_output.confidence

            if risk_order.get(detection_output.risk_level, 0) > risk_order.get(max_risk, 0):
                max_risk = detection_output.risk_level

            # Store slice analysis
            slice_analyses.append({
                "judged": True,
                "slice_id": slice_item.get("slice_id"),
                "slice_purpose": slice_item.get("purpose", ""),
                "code_snippet": code_context,
                "api_sequence": api_output.api_sequence,
                "action_sequence": api_output.action_sequence,
                "object_sequence": api_output.object_sequence,
                "intention_sequence": api_output.intention_sequence,
                "is_malicious": detection_output.is_malicious,
                "confidence": detection_output.confidence,
                "risk_level": detection_output.risk_level,
                "matched_patterns": detection_output.matched_patterns,
                "llm_reasoning": detection_output.llm_reasoning,
                "explanation": detection_output.explanation,
                "recommendation": detection_output.recommendation
            })

        analysis_time = (datetime.now() - start_time).total_seconds()

        return FileAnalysisResult(
            file_path=str(file_path),
            file_type=file_path.suffix,
            priority=priority,
            slices=[asdict(s) if hasattr(s, '__dict__') else s for s in slices],
            slice_count=n_fragments,
            slice_analyses=slice_analyses,
            is_malicious=malicious_count > 0,
            max_confidence=max_confidence,
            max_risk_level=max_risk,
            malicious_slice_count=malicious_count,
            analysis_time=analysis_time
        )

    except Exception as e:
        logger.error(f"Error analyzing {file_path.name}: {e}")
        return FileAnalysisResult(
            file_path=str(file_path),
            file_type=file_path.suffix,
            priority=priority,
            slices=[],
            slice_count=0,
            slice_analyses=[],
            is_malicious=False,
            max_confidence=0.0,
            max_risk_level="unknown",
            malicious_slice_count=0,
            analysis_time=(datetime.now() - start_time).total_seconds(),
            error=str(e)
        )



def _cost_knobs():
    """batch_per_file / skip_judge_on_empty from settings.detection_tools.pyguard_slicing
    (env fallback), read per file so the console change applies without a restart."""
    batch = os.getenv("PYGUARD_BATCH_PER_FILE", "1") not in ("0", "false", "False")
    skip = os.getenv("PYGUARD_SKIP_JUDGE_ON_EMPTY", "1") not in ("0", "false", "False")
    try:
        from runtime_config import get_section
        cfg = (get_section("detection_tools", {}) or {}).get("pyguard_slicing") or {}
        if cfg.get("batch_per_file") is not None:
            batch = bool(cfg["batch_per_file"])
        if cfg.get("skip_judge_on_empty") is not None:
            skip = bool(cfg["skip_judge_on_empty"])
    except Exception:
        pass
    return batch, skip


def _build_slicer(task: Dict[str, Any]) -> CodeSlicer:
    """Rebuild the configured slicer inside a pool worker.

    A CodeSlicer instance cannot be handed to a subprocess, so the *configuration*
    travels in the task dict instead. Without this the worker silently fell back to
    the default LLM slicer and any slicer passed to PackageAnalyzer was ignored for
    every parallel run.
    """
    spec = task.get("slicing") or {}
    if spec.get("engine") == "static":
        try:
            from .static_slicer import HybridSlicing
            return CodeSlicer(HybridSlicing(
                seed_map=spec.get("seed_map") or {},
                workdir=spec.get("workdir"),
                llm_fallback=spec.get("llm_fallback", True),
            ))
        except Exception as e:                      # pragma: no cover - defensive
            logger.warning(f"static slicer unavailable in worker, using LLM slicing: {e}")
    return CodeSlicer()


def _multiprocess_file_runner(task: Dict[str, Any]) -> FileAnalysisResult:
    """Entry point for multiprocessing pool."""
    slicer = _build_slicer(task)
    extractor = APISequenceExtractor()
    detector = MaliceDetector()
    return _analyze_file_core(
        file_path=Path(task["file_path"]),
        priority=task["priority"],
        slicer=slicer,
        extractor=extractor,
        detector=detector,
        package_name=task.get("package_name"),
        package_purpose=task.get("package_purpose"),
        package_features=task.get("package_features")
    )


def _build_error_result(file_path: str, priority: str, error: str) -> FileAnalysisResult:
    return FileAnalysisResult(
        file_path=file_path,
        file_type=Path(file_path).suffix,
        priority=priority,
        slices=[],
        slice_count=0,
        slice_analyses=[],
        is_malicious=False,
        max_confidence=0.0,
        max_risk_level="unknown",
        malicious_slice_count=0,
        analysis_time=0.0,
        error=error
    )


class PackageAnalyzer:
    """Unified package analysis interface"""
    
    # File priority definitions
    PYPI_HIGH_PRIORITY = ['setup.py', '__init__.py']
    NPM_HIGH_PRIORITY = ['index.js', 'package.json']
    
    # File extension definitions
    PYPI_EXTENSIONS = {'.py', '.sh'}
    NPM_EXTENSIONS = {'.js', '.json', '.mjs', '.cjs', '.ts'}   # .ts/.mjs/.cjs added 2026-09-09: TypeScript-first npm packages
    
    def __init__(
        self,
        slicer: Optional[CodeSlicer] = None,
        extractor: Optional[APISequenceExtractor] = None,
        detector: Optional[MaliceDetector] = None,
        understanding_engine: Optional[PackageUnderstandingEngine] = None
    ):
        """
        Initialize package analyzer
        
        Args:
            slicer: Custom code slicer (optional)
            extractor: Custom API extractor (optional)
            detector: Custom malice detector (optional)
            understanding_engine: Custom package understanding engine (optional)
        """
        # Load configuration
        self.max_files = PyGuardConfig.MAX_ANALYSIS_FILES
        self.file_analysis_workers = PyGuardConfig.get_file_analysis_workers()
        
        # Initialize analysis engines
        self.slicer = slicer or CodeSlicer()
        self.extractor = extractor or APISequenceExtractor()
        self.detector = detector or MaliceDetector()
        self.understanding_manager = PackageUnderstandingManager(understanding_engine)
        
        logger.info(
            "PackageAnalyzer initialized with max_files=%s, file_analysis_workers=%s",
            self.max_files,
            self.file_analysis_workers
        )
    
    def _find_shallowest_readme(self, package_path: Path) -> Optional[Path]:
        """
        Find the shallowest (closest to root) README.md file
        
        Returns:
            Path to README.md if found, None otherwise
        """
        readme_files = []
        
        # Search for README.md files (case-insensitive)
        for file_path in package_path.rglob('*'):
            if file_path.is_file() and file_path.name.lower() == 'readme.md':
                readme_files.append(file_path)
        
        if not readme_files:
            logger.info("No README.md found in package")
            return None
        
        # Sort by depth (number of parts relative to package_path)
        def get_depth(file_path: Path) -> int:
            try:
                relative_path = file_path.relative_to(package_path)
                return len(relative_path.parts)
            except ValueError:
                return 999
        
        readme_files.sort(key=get_depth)
        shallowest = readme_files[0]
        
        logger.info(f"Found README.md at depth {get_depth(shallowest)}: {shallowest.relative_to(package_path)}")
        return shallowest
    
    def _discover_files(
        self, 
        package_path: Path, 
        package_manager: str
    ) -> Tuple[List[Path], List[Path]]:
        """
        Discover and prioritize files in package
        
        Returns:
            (high_priority_files, normal_priority_files)
        """
        if package_manager.lower() == 'pypi':
            high_priority_names = self.PYPI_HIGH_PRIORITY
            extensions = self.PYPI_EXTENSIONS
        elif package_manager.lower() == 'npm':
            high_priority_names = self.NPM_HIGH_PRIORITY
            extensions = self.NPM_EXTENSIONS
        else:
            raise ValueError(f"Unsupported package manager: {package_manager}")
        
        high_priority_files = []
        normal_files = []
        
        # Walk through all files in package
        for file_path in package_path.rglob('*'):
            if not file_path.is_file():
                continue
            
            # Check if file has target extension
            if file_path.suffix not in extensions:
                continue
            
            # Check priority
            if file_path.name in high_priority_names:
                high_priority_files.append(file_path)
            else:
                normal_files.append(file_path)
        
        # Sort by depth (shallower first) then by name for deterministic ordering
        # Depth is calculated by the number of path components relative to package_path
        def sort_key(file_path: Path) -> tuple:
            try:
                relative_path = file_path.relative_to(package_path)
                depth = len(relative_path.parts)
            except ValueError:
                depth = 999  # fallback for paths not relative to package_path
            return (depth, str(file_path))
        
        high_priority_files.sort(key=sort_key)
        normal_files.sort(key=sort_key)
        
        logger.info(
            f"Discovered {len(high_priority_files)} high-priority files, "
            f"{len(normal_files)} normal files"
        )
        
        return high_priority_files, normal_files
    
    def _execute_file_tasks(self, tasks: List[Dict[str, Any]]) -> List[FileAnalysisResult]:
        """Run file analysis tasks sequentially or in parallel based on configuration."""
        if not tasks:
            return []
        
        # Fallback to sequential execution when workers <= 1
        if self.file_analysis_workers <= 1 or len(tasks) == 1:
            results = []
            for task in tasks:
                results.append(self._analyze_file(
                    file_path=Path(task["file_path"]),
                    priority=task["priority"],
                    package_name=task.get("package_name"),
                    package_purpose=task.get("package_purpose"),
                    package_features=task.get("package_features")
                ))
            return results
        
        results: List[Optional[FileAnalysisResult]] = [None] * len(tasks)
        logger.info("Running file analysis with %s parallel workers", self.file_analysis_workers)
        
        with ProcessPoolExecutor(max_workers=self.file_analysis_workers) as executor:
            future_to_index = {}
            for idx, task in enumerate(tasks):
                future = executor.submit(_multiprocess_file_runner, task)
                future_to_index[future] = idx
            
            for future in as_completed(future_to_index):
                idx = future_to_index[future]
                task = tasks[idx]
                try:
                    results[idx] = future.result()
                except Exception as exc:
                    logger.error(
                        "Parallel analysis failed for %s: %s",
                        task.get("file_path"),
                        exc
                    )
                    results[idx] = _build_error_result(task.get("file_path", ""), task.get("priority", "normal"), str(exc))
        
        # Filter out any None slots just in case
        return [res for res in results if res is not None]
    
    def _analyze_file(
        self, 
        file_path: Path, 
        priority: str,
        package_name: Optional[str] = None,
        package_purpose: Optional[str] = None,
        package_features: Optional[str] = None
    ) -> FileAnalysisResult:
        return _analyze_file_core(
            file_path=file_path,
            priority=priority,
            slicer=self.slicer,
            extractor=self.extractor,
            detector=self.detector,
            package_name=package_name,
            package_purpose=package_purpose,
            package_features=package_features
        )
    
    def analyze_package(
        self,
        package_path: str,
        package_manager: str,
        version: str = "unknown",
        output_path: Optional[str] = None
    ) -> PackageAnalysisResult:
        """
        Analyze a complete package
        
        Args:
            package_path: Path to extracted package directory
            package_manager: 'pypi' or 'npm'
            version: Package version (default: "unknown")
            output_path: Optional path to save results (JSON)
        
        Returns:
            PackageAnalysisResult with complete analysis
        """
        start_time = datetime.now()
        package_path = Path(package_path)
        
        if not package_path.exists():
            raise FileNotFoundError(f"Package path not found: {package_path}")
        
        logger.info(f"Starting package analysis: {package_path.name}")
        logger.info(f"Package manager: {package_manager}")
        
        # Step 1: Get package-level understanding from README
        package_purpose = None
        package_features = None
        
        readme_path = self._find_shallowest_readme(package_path)
        if readme_path:
            try:
                logger.info("Analyzing package documentation for understanding...")
                understanding_dict = self.understanding_manager.understand_package(
                    package_name=package_path.name,
                    version=version,
                    file_list=[str(readme_path)]
                )
                package_purpose = understanding_dict.get("package_purpose")
                package_features = understanding_dict.get("package_features")
                logger.info(f"Package understanding obtained: {package_purpose[:100] if package_purpose else 'N/A'}...")
            except Exception as e:
                logger.warning(f"Failed to get package understanding: {e}")
        else:
            logger.info("No README found, skipping package understanding")
        
        # Step 2: Discover files
        high_priority_files, normal_files = self._discover_files(
            package_path, package_manager
        )
        
        # Early return if no relevant files found
        total_files = len(high_priority_files) + len(normal_files)
        if total_files == 0:
            logger.info(f"No relevant files found in package {package_path.name}, returning empty result")
            return PackageAnalysisResult(
                package_path=str(package_path),
                package_manager=package_manager,
                analysis_timestamp=datetime.now().isoformat(),
                total_files_found=0,
                total_files_analyzed=0,
                high_priority_files=0,
                file_results=[],
                is_package_malicious=False,
                malicious_file_count=0,
                max_risk_level="benign",
                total_analysis_time=0.0,
                package_purpose=package_purpose,
                package_features=package_features,
                configuration={
                    "max_files": self.max_files,
                    "package_manager": package_manager
                }
            )
        
        # Apply file limit to normal priority files
        if self.max_files is not None:
            normal_files = normal_files[:self.max_files]
            logger.info(f"Limited normal files to {len(normal_files)} (max_files={self.max_files})")
        
        # Step 3: Analyze all files (pass package understanding to each)
        file_tasks: List[Dict[str, Any]] = []
        slicing_spec = getattr(self, "slicing_spec", None)

        for priority, group in (("high", high_priority_files), ("normal", normal_files)):
            for file_path in group:
                task = {
                    "file_path": str(file_path),
                    "priority": priority,
                    "package_name": package_path.name,
                    "package_purpose": package_purpose,
                    "package_features": package_features,
                }
                if slicing_spec:
                    task["slicing"] = slicing_spec
                file_tasks.append(task)
        
        file_results = self._execute_file_tasks(file_tasks)
        
        # Aggregate package-level results
        malicious_file_count = sum(1 for r in file_results if r.is_malicious)
        is_package_malicious = malicious_file_count > 0
        
        max_risk = "benign"
        risk_order = {"benign": 0, "low": 1, "medium": 2, "high": 3, "unknown": 0}
        for result in file_results:
            if risk_order.get(result.max_risk_level, 0) > risk_order.get(max_risk, 0):
                max_risk = result.max_risk_level
        
        total_analysis_time = (datetime.now() - start_time).total_seconds()
        
        package_result = PackageAnalysisResult(
            package_path=str(package_path),
            package_manager=package_manager,
            analysis_timestamp=datetime.now().isoformat(),
            total_files_found=len(high_priority_files) + len(normal_files),
            total_files_analyzed=len(file_results),
            high_priority_files=len(high_priority_files),
            file_results=file_results,
            is_package_malicious=is_package_malicious,
            malicious_file_count=malicious_file_count,
            max_risk_level=max_risk,
            total_analysis_time=total_analysis_time,
            package_purpose=package_purpose,
            package_features=package_features,
            configuration={
                "max_files": self.max_files,
                "package_manager": package_manager
            }
        )
        
        # Save results if output path specified
        if output_path:
            self._save_results(package_result, output_path)
        
        logger.info(f"Package analysis complete: {package_path.name}")
        logger.info(f"Malicious: {is_package_malicious}, Risk: {max_risk}")
        logger.info(f"Total time: {total_analysis_time:.2f}s")
        
        return package_result
    
    def _save_results(self, result: PackageAnalysisResult, output_path: str):
        """Save analysis results to JSON file"""
        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        
        # Convert to dict for JSON serialization
        result_dict = asdict(result)
        
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(result_dict, f, indent=2, ensure_ascii=False)
        
        logger.info(f"Results saved to: {output_path}")
    
    def print_summary(self, result: PackageAnalysisResult):
        """Print a human-readable summary"""
        print("\n" + "=" * 80)
        print(f"Package Analysis Summary: {Path(result.package_path).name}")
        print("=" * 80)
        print(f"Package Manager: {result.package_manager}")
        print(f"Analysis Time: {result.analysis_timestamp}")
        print(f"Total Time: {result.total_analysis_time:.2f}s")
        print()
        
        # Package Understanding
        if result.package_purpose or result.package_features:
            print("Package Understanding:")
            print("-" * 80)
            if result.package_purpose:
                print(f"Purpose: {result.package_purpose}")
            if result.package_features:
                print(f"Features: {result.package_features}")
            print()
        
        print(f"Files Found: {result.total_files_found}")
        print(f"Files Analyzed: {result.total_files_analyzed}")
        print(f"  - High Priority: {result.high_priority_files}")
        print(f"  - Normal Priority: {result.total_files_analyzed - result.high_priority_files}")
        print()
        print(f"Malicious: {'YES' if result.is_package_malicious else 'NO'}")
        print(f"Risk Level: {result.max_risk_level.upper()}")
        print(f"Malicious Files: {result.malicious_file_count}/{result.total_files_analyzed}")
        print()
        
        if result.malicious_file_count > 0:
            print("Malicious Files Detected:")
            print("-" * 80)
            for file_result in result.file_results:
                if file_result.is_malicious:
                    print(f"  [{file_result.priority.upper()}] {Path(file_result.file_path).name}")
                    print(f"    Risk: {file_result.max_risk_level}, Confidence: {file_result.max_confidence:.2f}")
                    print(f"    Malicious Slices: {file_result.malicious_slice_count}/{file_result.slice_count}")
                    print()
        
        print("=" * 80)


# def main():
#     """Example usage"""
#     # Example: Analyze a PyPI package
#     analyzer = PackageAnalyzer()
    
#     result = analyzer.analyze_package(
#         package_path="/home/dev/MaliVerse/examples/adm3-1.8.0",
#         package_manager="pypi",
#         version="1.8.0",
#         output_path="/home/dev/MaliVerse/analysis_result.json"
#     )
    
#     analyzer.print_summary(result)


# if __name__ == "__main__":
#     main()

