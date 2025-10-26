# -*- coding: UTF-8 -*-
"""
WebDriver Manager for PyGuard Monitor
Provides shared WebDriver instances for RSS collectors
"""

import os
import atexit
from pathlib import Path
from selenium import webdriver
from selenium.webdriver.chrome.service import Service
from selenium.webdriver.chrome.options import Options
from configs.config import MonitorConfig


class WebDriverManager:
    """
    Singleton WebDriver manager that provides reusable Chrome driver instances.
    Similar to Intelliradar's crawler base, but designed for PyGuard's monitoring needs.
    """
    
    _instance = None
    _driver = None
    
    def __new__(cls):
        if cls._instance is None:
            cls._instance = super(WebDriverManager, cls).__new__(cls)
        return cls._instance
    
    def __init__(self):
        # Only initialize once
        if not hasattr(self, '_initialized'):
            self._initialized = True
            # Register cleanup on exit
            atexit.register(self.cleanup)
    
    def get_driver(self) -> webdriver.Chrome:
        """
        Get or create a shared Chrome driver instance.
        This driver can be reused across multiple RSS parsing operations.
        """
        if self._driver is None:
            self._driver = self._create_driver()
            print("🌐 WebDriver initialized for PyGuard monitor")
        return self._driver
    
    def _create_driver(self) -> webdriver.Chrome:
        """Create a new Chrome driver with appropriate options"""
        chrome_options = Options()
        
        # Essential headless mode arguments
        chrome_options.add_argument('--headless=new')  # Use new headless mode
        chrome_options.add_argument('--no-sandbox')
        chrome_options.add_argument('--disable-dev-shm-usage')
        chrome_options.add_argument('--disable-gpu')
        
        # Additional stability arguments
        chrome_options.add_argument('--disable-software-rasterizer')
        chrome_options.add_argument('--disable-extensions')
        chrome_options.add_argument('--disable-setuid-sandbox')
        chrome_options.add_argument('--disable-blink-features=AutomationControlled')
        chrome_options.add_argument('--remote-debugging-port=9222')  # Important for headless
        chrome_options.add_argument('--window-size=1920,1080')
        
        # User agent
        chrome_options.add_argument('--user-agent=Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36')
        
        # Additional preferences to avoid issues
        chrome_options.add_experimental_option('excludeSwitches', ['enable-logging', 'enable-automation'])
        chrome_options.add_experimental_option('useAutomationExtension', False)
        
        # Use chromedriver path from config
        chromedriver_path = MonitorConfig.CHROMEDRIVER_PATH
        
        if chromedriver_path.exists():
            print(f"Using chromedriver from: {chromedriver_path}")
            service = Service(str(chromedriver_path))
            driver = webdriver.Chrome(service=service, options=chrome_options)
        else:
            # Fallback: try system chromedriver
            print(f"Chromedriver not found at {chromedriver_path}, using system chromedriver")
            driver = webdriver.Chrome(options=chrome_options)
        
        driver.set_page_load_timeout(30)
        driver.implicitly_wait(10)
        
        return driver
    
    def reset_driver(self):
        """Reset the driver (close and recreate). Useful if driver gets stuck."""
        if self._driver:
            try:
                self._driver.quit()
            except Exception as e:
                print(f"Error quitting driver: {e}")
            finally:
                self._driver = None
        
        # Create new driver
        self._driver = self._create_driver()
        print("🔄 WebDriver reset")
    
    def cleanup(self):
        """Clean up the driver on exit"""
        if self._driver:
            try:
                self._driver.quit()
                print("🧹 WebDriver cleaned up")
            except Exception as e:
                print(f"Error during cleanup: {e}")
            finally:
                self._driver = None


# Global instance
_webdriver_manager = WebDriverManager()


def get_shared_driver() -> webdriver.Chrome:
    """
    Get the shared WebDriver instance.
    This is the main entry point for RSS collectors.
    """
    return _webdriver_manager.get_driver()


def reset_shared_driver():
    """Reset the shared driver if it gets stuck"""
    _webdriver_manager.reset_driver()


def cleanup_driver():
    """Manually cleanup the driver"""
    _webdriver_manager.cleanup()

