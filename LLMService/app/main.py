#!/usr/bin/env python3
"""
LLM Service - Unified LLM API Service
Provides centralized LLM access for IntelliRadar and PyGuard
"""

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import List, Dict, Optional, Any, Callable
import logging
import sys
import asyncio
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from enum import Enum
import time
import uuid

# Add app directory to path
sys.path.insert(0, str(Path(__file__).parent))

from llm_agent import LLMAgent

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

app = FastAPI(
    title="LLM Service",
    description="Unified LLM API Service for MaliVerse Platform",
    version="1.0.0"
)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Initialize LLM Agent
llm_agent = None
# Concurrency control
query_semaphore = None
executor = None
# Request queue system
request_queue = None
queue_workers = []

class RequestType(Enum):
    QUERY = "query"
    EMBEDDING = "embedding"

@dataclass
class QueueTask:
    """Task to be processed by queue workers"""
    task_id: str
    request_type: RequestType
    func: Callable
    args: tuple
    kwargs: dict
    future: asyncio.Future
    created_at: float

class RequestQueue:
    """Message queue for managing LLM requests with worker pool"""
    
    def __init__(self, max_workers: int = 10, max_queue_size: int = 100):
        self.max_workers = max_workers
        self.max_queue_size = max_queue_size
        self.queue = asyncio.Queue(maxsize=max_queue_size)
        self.workers = []
        self.running = False
        self.stats = {
            "total_queued": 0,
            "total_processed": 0,
            "total_failed": 0,
            "current_queue_size": 0
        }
        self.executor = ThreadPoolExecutor(max_workers=max_workers * 2, thread_name_prefix="llm_worker")


    async def start(self):
        """Start the queue worker pool"""
        if self.running:
            return
        
        self.running = True
        # Create worker coroutines
        for i in range(self.max_workers):
            worker = asyncio.create_task(self._worker(f"worker-{i}"))
            self.workers.append(worker)
        
        logger.info(f"Request queue started with {self.max_workers} workers, max queue size: {self.max_queue_size}")


    async def stop(self):
        """Stop the queue worker pool"""
        self.running = False
        
        # Wait for all tasks to complete
        await self.queue.join()
        
        # Cancel all workers
        for worker in self.workers:
            worker.cancel()
        
        # Wait for workers to finish
        await asyncio.gather(*self.workers, return_exceptions=True)
        
        # Shutdown executor
        self.executor.shutdown(wait=True)
        
        logger.info("Request queue stopped")


    async def _worker(self, worker_name: str):
        """Worker coroutine that processes tasks from the queue"""
        logger.info(f"Queue worker {worker_name} started")
        
        while self.running:
            try:
                # Get task from queue (with timeout to allow checking self.running)
                try:
                    task = await asyncio.wait_for(self.queue.get(), timeout=1.0)
                except asyncio.TimeoutError:
                    continue
                
                self.stats["current_queue_size"] = self.queue.qsize()
                
                try:
                    # Execute the task in thread pool (for sync LLM calls)
                    loop = asyncio.get_event_loop()
                    result = await loop.run_in_executor(
                        self.executor,
                        task.func,
                        *task.args,
                        **task.kwargs
                    )
                    
                    # Set result in future
                    if not task.future.done():
                        task.future.set_result(result)
                    
                    self.stats["total_processed"] += 1
                    
                    elapsed = time.time() - task.created_at
                    logger.debug(f"Worker {worker_name} completed task {task.task_id} in {elapsed:.2f}s")
                    
                except Exception as e:
                    self.stats["total_failed"] += 1
                    logger.error(f"Worker {worker_name} failed task {task.task_id}: {e}", exc_info=True)
                    
                    # Set exception in future
                    if not task.future.done():
                        task.future.set_exception(e)
                
                finally:
                    # Mark task as done
                    self.queue.task_done()
                    self.stats["current_queue_size"] = self.queue.qsize()
            
            except asyncio.CancelledError:
                logger.info(f"Queue worker {worker_name} cancelled")
                break
            except Exception as e:
                logger.error(f"Queue worker {worker_name} error: {e}", exc_info=True)
        
        logger.info(f"Queue worker {worker_name} stopped")


    async def submit(self, request_type: RequestType, func: Callable, *args, **kwargs) -> Any:
        """
        Submit a task to the queue and return the result
        
        Args:
            request_type: Type of request (QUERY or EMBEDDING)
            func: Function to execute
            *args: Positional arguments for func
            **kwargs: Keyword arguments for func
        
        Returns:
            Result from func execution
        
        Raises:
            HTTPException: If queue is full or task execution fails
        """
        task_id = str(uuid.uuid4())[:8]
        
        # Create future for result
        future = asyncio.Future()
        
        # Create task
        task = QueueTask(
            task_id=task_id,
            request_type=request_type,
            func=func,
            args=args,
            kwargs=kwargs,
            future=future,
            created_at=time.time()
        )
        
        # Put task in queue (will wait if queue is full, but we have maxsize limit)
        # If queue is full, put() will wait, but since we set maxsize, it will block
        # We use a timeout to avoid indefinite waiting
        try:
            # Try to put with a reasonable timeout - if queue is full, wait longer
            # Use 30 seconds timeout to allow for busy periods but prevent indefinite blocking
            await asyncio.wait_for(self.queue.put(task), timeout=30.0)
            self.stats["total_queued"] += 1
            self.stats["current_queue_size"] = self.queue.qsize()
            
            logger.debug(f"Task {task_id} ({request_type.value}) queued. Queue size: {self.queue.qsize()}/{self.max_queue_size}")
            
        except asyncio.TimeoutError:
            # Queue is full and couldn't add within timeout
            raise HTTPException(
                status_code=503,
                detail=f"Request queue is full ({self.queue.qsize()}/{self.max_queue_size}). Please try again later."
            )
        
        # Wait for task to complete and return result
        # Use a timeout to prevent indefinite waiting if worker gets stuck
        try:
            # Wait up to 5 minutes for task completion (LLM calls can be slow)
            result = await asyncio.wait_for(future, timeout=300.0)
            return result
        except asyncio.TimeoutError:
            # Task took too long - worker might be stuck
            logger.error(f"Task {task_id} timed out after 300 seconds")
            raise HTTPException(
                status_code=504,
                detail="Request processing timed out. The service may be overloaded."
            )
        except Exception as e:
            # Re-raise as HTTPException for API errors
            if isinstance(e, HTTPException):
                raise
            raise HTTPException(status_code=500, detail=f"Task execution failed: {str(e)}")


    def get_stats(self) -> Dict:
        """Get queue statistics"""
        return {
            **self.stats,
            "max_workers": self.max_workers,
            "max_queue_size": self.max_queue_size,
            "queue_size": self.queue.qsize(),
            "available_slots": self.max_queue_size - self.queue.qsize()
        }


@app.on_event("startup")
async def startup_event():
    """Initialize LLM Agent and request queue on startup"""
    global llm_agent, query_semaphore, executor, request_queue, queue_workers
    
    try:
        llm_agent = LLMAgent()
        
        # Get max concurrent queries from config
        max_concurrent = llm_agent.config.get("max_concurrent_queries", 10)
        max_queue_size = llm_agent.config.get("max_queue_size", 100)  # Maximum queue size
        
        # Initialize request queue with worker pool
        request_queue = RequestQueue(max_workers=max_concurrent, max_queue_size=max_queue_size)
        await request_queue.start()
        
        # Keep semaphore for backward compatibility (if needed)
        query_semaphore = asyncio.Semaphore(max_concurrent)
        
        # Create thread pool executor (now managed by RequestQueue)
        executor = request_queue.executor
        
        logger.info("LLM Service started successfully")
        logger.info(f"Current model: {llm_agent._get_current_model()}")
        logger.info(f"Max concurrent workers: {max_concurrent}")
        logger.info(f"Max queue size: {max_queue_size}")
    except Exception as e:
        logger.error(f"Failed to initialize LLM Service: {e}")
        raise


@app.on_event("shutdown")
async def shutdown_event():
    """Cleanup on shutdown"""
    global request_queue
    if request_queue:
        await request_queue.stop()
        logger.info("Request queue shut down")


@app.get("/health")
async def health_check():
    """Health check endpoint"""
    if llm_agent is None:
        raise HTTPException(status_code=503, detail="LLM Agent not initialized")
    
    if request_queue is None:
        raise HTTPException(status_code=503, detail="Request queue not initialized")
    
    queue_stats = request_queue.get_stats()
    
    return {
        "status": "healthy",
        "model": llm_agent._get_current_model(),
        "query_type": llm_agent.query_type,
        "max_concurrent_workers": queue_stats["max_workers"],
        "queue_size": queue_stats["queue_size"],
        "max_queue_size": queue_stats["max_queue_size"],
        "available_slots": queue_stats["available_slots"],
        "queue_stats": {
            "total_queued": queue_stats["total_queued"],
            "total_processed": queue_stats["total_processed"],
            "total_failed": queue_stats["total_failed"]
        }
    }

# Request/Response Models
class Message(BaseModel):
    role: str
    content: str

class QueryRequest(BaseModel):
    messages: List[Message]
    max_tokens: Optional[int] = None
    temperature: Optional[float] = None
    top_p: Optional[float] = None
    frequency_penalty: Optional[float] = None
    presence_penalty: Optional[float] = None
    response_format: Optional[Dict[str, Any]] = None
    seed: Optional[int] = None
    reasoning_effort: Optional[str] = None
    extract_json: Optional[bool] = None

class QueryResponse(BaseModel):
    content: str
    model: str
    query_type: str

class EmbeddingRequest(BaseModel):
    text: str

class EmbeddingResponse(BaseModel):
    embedding: List[float]
    dimension: int
    model: str

class TokenCountRequest(BaseModel):
    text: str

class TokenCountResponse(BaseModel):
    count: int
    model: str

class TokenSliceRequest(BaseModel):
    content: str
    token_limit: Optional[int] = None

class TokenSliceResponse(BaseModel):
    segments: List[str]
    count: int

@app.post("/query", response_model=QueryResponse)
async def perform_query(request: QueryRequest):
    """
    Perform LLM query with message queue-based concurrency control
    
    This is the main endpoint for LLM text generation.
    Supports OpenAI, Azure OpenAI, Ollama, Xinference, and Custom OpenAI backends.
    
    Requests are queued and processed by worker pool based on max_concurrent_queries config.
    The queue can handle more requests than max_concurrent_queries, with requests waiting
    in the queue until a worker becomes available.
    """
    if llm_agent is None:
        raise HTTPException(status_code=503, detail="LLM Agent not initialized")
    
    if request_queue is None:
        raise HTTPException(status_code=503, detail="Request queue not initialized")
    
    # Validate messages before queuing
    if not request.messages or len(request.messages) == 0:
        raise HTTPException(status_code=400, detail="Messages list cannot be empty")
    
    # Validate message content
    for msg in request.messages:
        if not msg.content or not msg.content.strip():
            raise HTTPException(status_code=400, detail="Message content cannot be empty")
    
    # Convert Pydantic models to dict format
    messages = [{"role": msg.role, "content": msg.content} for msg in request.messages]
    
    # Prepare parameters
    params = {}
    if request.max_tokens is not None:
        params["max_tokens"] = request.max_tokens
    if request.temperature is not None:
        params["temperature"] = request.temperature
    if request.top_p is not None:
        params["top_p"] = request.top_p
    if request.frequency_penalty is not None:
        params["frequency_penalty"] = request.frequency_penalty
    if request.presence_penalty is not None:
        params["presence_penalty"] = request.presence_penalty
    if request.response_format is not None:
        params["response_format"] = request.response_format
    if request.seed is not None:
        params["seed"] = request.seed
    if request.reasoning_effort is not None:
        params["reasoning_effort"] = request.reasoning_effort
    if request.extract_json is not None:
        params["extract_json"] = request.extract_json
    
    # Define the query function
    def _execute_query():
        return llm_agent.perform_query(messages, **params)
    
    # Submit to queue and wait for result
    try:
        start_time = time.time()
        logger.info(f"Submitting query to queue (queue size: {request_queue.queue.qsize()})")
        
        response = await request_queue.submit(RequestType.QUERY, _execute_query)
        
        elapsed = time.time() - start_time
        logger.info(f"Query completed in {elapsed:.2f}s")
        
        return QueryResponse(
            content=response,
            model=llm_agent._get_current_model(),
            query_type=llm_agent.query_type
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Query failed: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Query failed: {str(e)}")


@app.post("/embedding", response_model=EmbeddingResponse)
async def generate_embedding(request: EmbeddingRequest):
    """
    Generate text embedding with message queue-based concurrency control
    
    Returns embedding vector for the input text.
    Embedding requests use the same queue system as queries.
    """
    if llm_agent is None:
        raise HTTPException(status_code=503, detail="LLM Agent not initialized")
    
    if request_queue is None:
        raise HTTPException(status_code=503, detail="Request queue not initialized")
    
    # Define the embedding function
    def _execute_embedding():
        return llm_agent.generate_embedding(request.text)
    
    # Submit to queue and wait for result
    try:
        start_time = time.time()
        logger.info(f"Submitting embedding to queue (queue size: {request_queue.queue.qsize()})")
        
        embedding = await request_queue.submit(RequestType.EMBEDDING, _execute_embedding)
        
        elapsed = time.time() - start_time
        logger.info(f"Embedding completed in {elapsed:.2f}s")
        
        return EmbeddingResponse(
            embedding=embedding.tolist(),
            dimension=len(embedding),
            model=llm_agent.embedding_model
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Embedding generation failed: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Embedding generation failed: {str(e)}")


@app.post("/tokens/count", response_model=TokenCountResponse)
async def count_tokens(request: TokenCountRequest):
    """
    Count tokens in text
    
    Returns the number of tokens in the input text.
    """
    if llm_agent is None:
        raise HTTPException(status_code=503, detail="LLM Agent not initialized")
    
    try:
        count = llm_agent.count_tokens(request.text)
        
        return TokenCountResponse(
            count=count,
            model=llm_agent.config.get("token_counting_model", "gpt-3.5-turbo-16k-0613")
        )
    except Exception as e:
        logger.error(f"Token counting failed: {e}")
        raise HTTPException(status_code=500, detail=f"Token counting failed: {str(e)}")


@app.post("/tokens/slice", response_model=TokenSliceResponse)
async def token_slice(request: TokenSliceRequest):
    """
    Slice text into segments based on token limit
    
    Returns list of text segments that fit within the token limit.
    """
    if llm_agent is None:
        raise HTTPException(status_code=503, detail="LLM Agent not initialized")
    
    try:
        segments = llm_agent.token_slice(request.content, request.token_limit)
        
        return TokenSliceResponse(
            segments=segments,
            count=len(segments)
        )
    except Exception as e:
        logger.error(f"Token slicing failed: {e}")
        raise HTTPException(status_code=500, detail=f"Token slicing failed: {str(e)}")


@app.get("/info")
async def get_info():
    """Get LLM service information including queue statistics"""
    if llm_agent is None:
        raise HTTPException(status_code=503, detail="LLM Agent not initialized")
    
    if request_queue is None:
        raise HTTPException(status_code=503, detail="Request queue not initialized")
    
    queue_stats = request_queue.get_stats()
    
    return {
        "query_type": llm_agent.query_type,
        "current_model": llm_agent._get_current_model(),
        "embedding_model": llm_agent.embedding_model,
        "embedding_dimension": llm_agent.dimension,
        "max_token_length": llm_agent.max_token_length,
        "reasoning_mode": llm_agent.reasoning_mode,
        "max_concurrent_queries": queue_stats["max_workers"],  # Backward compatibility
        "max_concurrent_workers": queue_stats["max_workers"],  # New field name
        "max_queue_size": queue_stats["max_queue_size"],
        "current_queue_size": queue_stats["queue_size"],
        "available_slots": queue_stats["available_slots"],
        "queue_statistics": {
            "total_queued": queue_stats["total_queued"],
            "total_processed": queue_stats["total_processed"],
            "total_failed": queue_stats["total_failed"]
        }
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8002)

