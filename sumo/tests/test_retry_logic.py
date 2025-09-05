#!/usr/bin/env python3
"""
Test retry logic in SumoSender
"""

import sys
import os
import unittest
from unittest.mock import patch, MagicMock
from requests.exceptions import Timeout, ConnectionError, RequestException
import requests

# Add parent directories to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from lib.sumo_sender import SumoSender

class TestRetryLogic(unittest.TestCase):
    """Test retry logic in SumoSender"""
    
    def test_successful_first_attempt(self):
        """Test that successful requests don't retry"""
        with patch('requests.post') as mock_post:
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_post.return_value = mock_response
            
            response = SumoSender._send_with_retry(
                url="http://test.sumologic.com",
                data=b"test data",
                headers={"Content-Type": "text/plain"},
                timeout=30,
                max_retries=3
            )
            
            self.assertEqual(response.status_code, 200)
            self.assertEqual(mock_post.call_count, 1)
    
    def test_retry_on_timeout(self):
        """Test retry logic on timeout errors"""
        with patch('requests.post') as mock_post:
            # First two attempts timeout, third succeeds
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_post.side_effect = [
                Timeout("Read timed out"),
                Timeout("Read timed out"),
                mock_response
            ]
            
            with patch('time.sleep'):  # Skip actual sleep
                response = SumoSender._send_with_retry(
                    url="http://test.sumologic.com",
                    data=b"test data",
                    headers={"Content-Type": "text/plain"},
                    timeout=30,
                    max_retries=3
                )
            
            self.assertEqual(response.status_code, 200)
            self.assertEqual(mock_post.call_count, 3)
    
    def test_retry_on_connection_error(self):
        """Test retry logic on connection errors"""
        with patch('requests.post') as mock_post:
            # First attempt connection error, second succeeds
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_post.side_effect = [
                ConnectionError("Connection refused"),
                mock_response
            ]
            
            with patch('time.sleep'):  # Skip actual sleep
                response = SumoSender._send_with_retry(
                    url="http://test.sumologic.com",
                    data=b"test data",
                    headers={"Content-Type": "text/plain"},
                    timeout=30,
                    max_retries=3
                )
            
            self.assertEqual(response.status_code, 200)
            self.assertEqual(mock_post.call_count, 2)
    
    def test_retry_exhausted(self):
        """Test that exception is raised after all retries are exhausted"""
        with patch('requests.post') as mock_post:
            # All attempts timeout
            mock_post.side_effect = Timeout("Read timed out")
            
            with patch('time.sleep'):  # Skip actual sleep
                with self.assertRaises(RequestException) as context:
                    SumoSender._send_with_retry(
                        url="http://test.sumologic.com",
                        data=b"test data",
                        headers={"Content-Type": "text/plain"},
                        timeout=30,
                        max_retries=2  # Will try 3 times total
                    )
            
            self.assertIn("Failed after 3 attempts", str(context.exception))
            self.assertEqual(mock_post.call_count, 3)
    
    def test_server_error_retry(self):
        """Test retry on 5xx server errors"""
        with patch('requests.post') as mock_post:
            # First attempt 500, second succeeds
            mock_response_500 = MagicMock()
            mock_response_500.status_code = 500
            mock_response_200 = MagicMock()
            mock_response_200.status_code = 200
            
            mock_post.side_effect = [
                mock_response_500,
                mock_response_200
            ]
            
            with patch('time.sleep'):  # Skip actual sleep
                response = SumoSender._send_with_retry(
                    url="http://test.sumologic.com",
                    data=b"test data",
                    headers={"Content-Type": "text/plain"},
                    timeout=30,
                    max_retries=3
                )
            
            self.assertEqual(response.status_code, 200)
            self.assertEqual(mock_post.call_count, 2)
    
    def test_client_error_no_retry(self):
        """Test that 4xx client errors don't retry"""
        with patch('requests.post') as mock_post:
            mock_response = MagicMock()
            mock_response.status_code = 400
            mock_post.return_value = mock_response
            
            response = SumoSender._send_with_retry(
                url="http://test.sumologic.com",
                data=b"test data",
                headers={"Content-Type": "text/plain"},
                timeout=30,
                max_retries=3
            )
            
            self.assertEqual(response.status_code, 400)
            self.assertEqual(mock_post.call_count, 1)  # No retry on client error
    
    def test_exponential_backoff(self):
        """Test exponential backoff timing"""
        with patch('requests.post') as mock_post:
            mock_post.side_effect = Timeout("Read timed out")
            
            sleep_times = []
            def track_sleep(seconds):
                sleep_times.append(seconds)
            
            with patch('time.sleep', side_effect=track_sleep):
                with self.assertRaises(RequestException):
                    SumoSender._send_with_retry(
                        url="http://test.sumologic.com",
                        data=b"test data",
                        headers={"Content-Type": "text/plain"},
                        timeout=30,
                        max_retries=3,
                        backoff_factor=2
                    )
            
            # Verify exponential backoff: 1, 2, 4
            self.assertEqual(len(sleep_times), 3)
            self.assertEqual(sleep_times[0], 1)
            self.assertEqual(sleep_times[1], 2)
            self.assertEqual(sleep_times[2], 4)
    
    def test_send_batch_with_retry(self):
        """Test send_batch method uses retry logic"""
        with patch('requests.post') as mock_post:
            # First attempt timeout, second succeeds
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_post.side_effect = [
                Timeout("Read timed out"),
                mock_response
            ]
            
            with patch('time.sleep'):  # Skip actual sleep
                response = SumoSender.send_batch(
                    url="http://test.sumologic.com",
                    batch=[{"message": "test"}],
                    timeout=30,
                    max_retries=3
                )
            
            self.assertEqual(response.status_code, 200)
            self.assertEqual(mock_post.call_count, 2)
    
    def test_send_raw_with_retry(self):
        """Test send_raw method uses retry logic"""
        with patch('requests.post') as mock_post:
            # First attempt timeout, second succeeds
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_post.side_effect = [
                Timeout("Read timed out"),
                mock_response
            ]
            
            with patch('time.sleep'):  # Skip actual sleep
                response = SumoSender.send_raw(
                    url="http://test.sumologic.com",
                    payload="test payload",
                    content_type="text/plain",
                    timeout=30,
                    max_retries=3
                )
            
            self.assertEqual(response.status_code, 200)
            self.assertEqual(mock_post.call_count, 2)

if __name__ == '__main__':
    unittest.main()