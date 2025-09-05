#!/usr/bin/env python3
"""
Sumo Logic HTTP sender - Common logic for sending data to Sumo Logic HTTP collectors
Extracted from replay.py (the working reference implementation)
"""

import json
import time
import requests
from typing import List, Dict, Union, Tuple, Optional
from requests.exceptions import RequestException, Timeout, ConnectionError


class SumoSender:
    """Handles sending data to Sumo Logic HTTP collectors with retry logic"""
    
    # Default retry configuration
    DEFAULT_MAX_RETRIES = 3
    DEFAULT_BACKOFF_FACTOR = 2
    DEFAULT_INITIAL_WAIT = 1  # seconds
    DEFAULT_MAX_WAIT = 60  # seconds
    
    @staticmethod
    def prepare_payload(batch: List[Union[Dict, str]]) -> Tuple[str, str]:
        """
        Prepare batch for sending to Sumo Logic
        Returns: (payload, content_type)
        
        This is the exact logic from replay.py that works correctly:
        - XML events (with _raw field) -> send as raw text
        - JSON events -> send as NDJSON
        """
        # Handle XML events differently - send raw XML instead of JSON wrapper
        if len(batch) == 1 and isinstance(batch[0], dict) and '_raw' in batch[0]:
            # Single XML event - send raw XML
            payload = batch[0]['_raw']
            content_type = 'text/plain'
        elif len(batch) > 1 and all(isinstance(event, dict) and '_raw' in event for event in batch):
            # Multiple XML events - send as raw XML lines
            payload = '\n'.join(event['_raw'] for event in batch)
            content_type = 'text/plain'
        elif len(batch) == 1:
            # Send single JSON event
            payload = json.dumps(batch[0])
            content_type = 'application/json'
        else:
            # Send batch as newline-delimited JSON
            payload = '\n'.join(json.dumps(event) for event in batch)
            content_type = 'text/plain'
            
        return payload, content_type
    
    @staticmethod
    def send_batch(url: str, batch: List[Union[Dict, str]], timeout: int = 30, 
                   max_retries: int = None, backoff_factor: float = None) -> requests.Response:
        """
        Send a batch of events to Sumo Logic with retry logic
        
        Args:
            url: Sumo Logic HTTP collector endpoint URL
            batch: List of events (dicts or strings)
            timeout: Request timeout in seconds
            max_retries: Maximum number of retry attempts (default: 3)
            backoff_factor: Exponential backoff multiplier (default: 2)
            
        Returns:
            Response object from requests.post
        """
        payload, content_type = SumoSender.prepare_payload(batch)
        
        # Headers exactly as in replay.py
        headers = {
            'Content-Type': content_type,
            'X-Sumo-Client': 'attack-data-replay'
        }
        
        # Use retry wrapper
        return SumoSender._send_with_retry(
            url=url,
            data=payload.encode('utf-8'),
            headers=headers,
            timeout=timeout,
            max_retries=max_retries,
            backoff_factor=backoff_factor
        )
    
    @staticmethod
    def send_raw(url: str, payload: str, content_type: str = 'text/plain', timeout: int = 30,
                 max_retries: int = None, backoff_factor: float = None) -> requests.Response:
        """
        Send raw payload to Sumo Logic with retry logic (used by campaign_runner)
        
        Args:
            url: Sumo Logic HTTP collector endpoint URL
            payload: Raw payload string
            content_type: Content-Type header value
            timeout: Request timeout in seconds
            max_retries: Maximum number of retry attempts (default: 3)
            backoff_factor: Exponential backoff multiplier (default: 2)
            
        Returns:
            Response object from requests.post
        """
        headers = {
            'Content-Type': content_type,
            'X-Sumo-Client': 'attack-data-replay'
        }
        
        # Use retry wrapper
        return SumoSender._send_with_retry(
            url=url,
            data=payload.encode('utf-8'),
            headers=headers,
            timeout=timeout,
            max_retries=max_retries,
            backoff_factor=backoff_factor
        )
    
    @staticmethod
    def _send_with_retry(url: str, data: bytes, headers: dict, timeout: int,
                        max_retries: Optional[int] = None, 
                        backoff_factor: Optional[float] = None) -> requests.Response:
        """
        Internal method to send request with exponential backoff retry logic
        
        Args:
            url: Target URL
            data: Request body as bytes
            headers: Request headers
            timeout: Request timeout in seconds
            max_retries: Maximum retry attempts
            backoff_factor: Exponential backoff multiplier
            
        Returns:
            Response object from successful request
            
        Raises:
            RequestException: After all retries are exhausted
        """
        if max_retries is None:
            max_retries = SumoSender.DEFAULT_MAX_RETRIES
        if backoff_factor is None:
            backoff_factor = SumoSender.DEFAULT_BACKOFF_FACTOR
            
        last_exception = None
        wait_time = SumoSender.DEFAULT_INITIAL_WAIT
        
        for attempt in range(max_retries + 1):
            try:
                response = requests.post(
                    url,
                    data=data,
                    headers=headers,
                    timeout=timeout
                )
                
                # Success or client error (4xx) - don't retry
                if response.status_code < 500:
                    return response
                    
                # Server error (5xx) - maybe retry
                if attempt < max_retries:
                    print(f"⚠️  Server error {response.status_code}, retrying in {wait_time}s (attempt {attempt + 1}/{max_retries})")
                    time.sleep(wait_time)
                    wait_time = min(wait_time * backoff_factor, SumoSender.DEFAULT_MAX_WAIT)
                else:
                    # Final attempt failed with server error
                    return response
                    
            except (Timeout, ConnectionError) as e:
                last_exception = e
                if attempt < max_retries:
                    print(f"⚠️  Request timeout/connection error, retrying in {wait_time}s (attempt {attempt + 1}/{max_retries}): {str(e)[:100]}")
                    time.sleep(wait_time)
                    wait_time = min(wait_time * backoff_factor, SumoSender.DEFAULT_MAX_WAIT)
                else:
                    # All retries exhausted
                    raise RequestException(f"Failed after {max_retries + 1} attempts: {str(e)}") from e
                    
            except RequestException as e:
                # Non-retryable error
                raise e
        
        # Should not reach here, but just in case
        if last_exception:
            raise RequestException(f"Failed after {max_retries + 1} attempts") from last_exception