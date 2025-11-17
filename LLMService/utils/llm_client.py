"""
LLM Service Client
Provides a client interface for IntelliRadar and PyGuard to call LLM Service
"""

import requests
import numpy as np
from typing import List, Dict, Optional, Any
import logging

logger = logging.getLogger(__name__)


class LLMServiceClient:
    """Client for LLM Service API"""
    
    def __init__(self, base_url: str = "http://llm-service:8002"):
        """
        Initialize LLM Service Client
        
        Args:
            base_url: Base URL of LLM Service (default: http://llm-service:8002)
        """
        self.base_url = base_url.rstrip('/')
        self.session = requests.Session()
        self.session.timeout = 300  # 5 minutes timeout for long queries


    def _check_health(self) -> bool:
        """Check if LLM Service is healthy"""
        try:
            response = self.session.get(f"{self.base_url}/health", timeout=5)
            return response.status_code == 200
        except Exception as e:
            logger.warning(f"Health check failed: {e}")
            return False


    def perform_query(
        self,
        messages: List[Dict[str, str]],
        max_tokens: Optional[int] = None,
        temperature: Optional[float] = None,
        top_p: Optional[float] = None,
        frequency_penalty: Optional[float] = None,
        presence_penalty: Optional[float] = None,
        response_format: Optional[Dict[str, Any]] = None,
        seed: Optional[int] = None,
        reasoning_effort: Optional[str] = None,
        extract_json: Optional[bool] = None
    ) -> str:
        """
        Perform LLM query
        
        Args:
            messages: List of message dicts with 'role' and 'content'
            max_tokens: Maximum tokens to generate
            temperature: Sampling temperature
            top_p: Nucleus sampling parameter
            frequency_penalty: Frequency penalty
            presence_penalty: Presence penalty
            response_format: Response format (e.g., {"type": "json_object"})
            seed: Random seed
            reasoning_effort: Reasoning effort (for reasoning models)
            extract_json: Whether to extract JSON from response
        
        Returns:
            Generated text response
        """
        payload = {
            "messages": messages
        }
        
        if max_tokens is not None:
            payload["max_tokens"] = max_tokens
        if temperature is not None:
            payload["temperature"] = temperature
        if top_p is not None:
            payload["top_p"] = top_p
        if frequency_penalty is not None:
            payload["frequency_penalty"] = frequency_penalty
        if presence_penalty is not None:
            payload["presence_penalty"] = presence_penalty
        if response_format is not None:
            payload["response_format"] = response_format
        if seed is not None:
            payload["seed"] = seed
        if reasoning_effort is not None:
            payload["reasoning_effort"] = reasoning_effort
        if extract_json is not None:
            payload["extract_json"] = extract_json
        
        try:
            response = self.session.post(
                f"{self.base_url}/query",
                json=payload,
                timeout=300
            )
            response.raise_for_status()
            result = response.json()
            return result["content"]
        except requests.exceptions.RequestException as e:
            logger.error(f"LLM query failed: {e}")
            raise


    def generate_embedding(self, text: str) -> np.ndarray:
        """
        Generate text embedding
        
        Args:
            text: Input text
        
        Returns:
            Embedding vector as numpy array
        """
        try:
            response = self.session.post(
                f"{self.base_url}/embedding",
                json={"text": text},
                timeout=60
            )
            response.raise_for_status()
            result = response.json()
            embedding = np.array(result["embedding"], dtype=np.float32)
            return embedding
        except requests.exceptions.RequestException as e:
            logger.error(f"Embedding generation failed: {e}")
            raise


    def count_tokens(self, text: str) -> int:
        """
        Count tokens in text
        
        Args:
            text: Input text
        
        Returns:
            Number of tokens
        """
        try:
            response = self.session.post(
                f"{self.base_url}/tokens/count",
                json={"text": text},
                timeout=10
            )
            response.raise_for_status()
            result = response.json()
            return result["count"]
        except requests.exceptions.RequestException as e:
            logger.error(f"Token counting failed: {e}")
            raise


    def token_slice(self, content: str, token_limit: Optional[int] = None) -> List[str]:
        """
        Slice text into segments based on token limit
        
        Args:
            content: Input text
            token_limit: Maximum tokens per segment
        
        Returns:
            List of text segments
        """
        payload = {"content": content}
        if token_limit is not None:
            payload["token_limit"] = token_limit
        
        try:
            response = self.session.post(
                f"{self.base_url}/tokens/slice",
                json=payload,
                timeout=30
            )
            response.raise_for_status()
            result = response.json()
            return result["segments"]
        except requests.exceptions.RequestException as e:
            logger.error(f"Token slicing failed: {e}")
            raise


    def get_info(self) -> Dict[str, Any]:
        """
        Get LLM service information
        
        Returns:
            Service information dict
        """
        try:
            response = self.session.get(f"{self.base_url}/info", timeout=5)
            response.raise_for_status()
            return response.json()
        except requests.exceptions.RequestException as e:
            logger.error(f"Failed to get service info: {e}")
            raise

