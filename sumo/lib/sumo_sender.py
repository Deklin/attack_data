#!/usr/bin/env python3
"""
Sumo Logic HTTP sender - Common logic for sending data to Sumo Logic HTTP collectors
Extracted from replay.py (the working reference implementation)
"""

import json
import requests
from typing import List, Dict, Union, Tuple


class SumoSender:
    """Handles sending data to Sumo Logic HTTP collectors"""
    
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
    def send_batch(url: str, batch: List[Union[Dict, str]], timeout: int = 30) -> requests.Response:
        """
        Send a batch of events to Sumo Logic
        
        Args:
            url: Sumo Logic HTTP collector endpoint URL
            batch: List of events (dicts or strings)
            timeout: Request timeout in seconds
            
        Returns:
            Response object from requests.post
        """
        payload, content_type = SumoSender.prepare_payload(batch)
        
        # Headers exactly as in replay.py
        headers = {
            'Content-Type': content_type,
            'X-Sumo-Client': 'attack-data-replay'
        }
        
        # Send exactly as replay.py does
        response = requests.post(
            url,
            data=payload.encode('utf-8'),
            headers=headers,
            timeout=timeout
        )
        
        return response
    
    @staticmethod
    def send_raw(url: str, payload: str, content_type: str = 'text/plain', timeout: int = 30) -> requests.Response:
        """
        Send raw payload to Sumo Logic (used by campaign_runner)
        
        Args:
            url: Sumo Logic HTTP collector endpoint URL
            payload: Raw payload string
            content_type: Content-Type header value
            timeout: Request timeout in seconds
            
        Returns:
            Response object from requests.post
        """
        headers = {
            'Content-Type': content_type,
            'X-Sumo-Client': 'attack-data-replay'
        }
        
        response = requests.post(
            url,
            data=payload.encode('utf-8'),
            headers=headers,
            timeout=timeout
        )
        
        return response