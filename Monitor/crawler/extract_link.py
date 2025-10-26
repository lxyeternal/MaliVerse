# -*- coding: UTF-8 -*-
"""
@Project ：MalDetect 
@File    ：downloadpkg.py
@Author  ：honywen
@Date    ：2023/7/4 00:45 
@Software: PyCharm
"""

import time
import requests
from bs4 import BeautifulSoup
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.common.by import By
from selenium.webdriver.support import expected_conditions as EC
from crawler.webdriver_manager import get_shared_driver


class PyPIPageParserWebDriver:
    """
    PyPI page parser using shared WebDriver instance.
    No longer creates individual driver per instance - uses shared driver from manager.
    """
    def __init__(self, url):
        self.url = url
        print(self.url)
        # Use shared driver instead of creating new one
        self.driver = get_shared_driver()
    

    def fetch_data(self):
        try:
            self.driver.get(self.url)
            time.sleep(5)
            return self.driver.page_source
        except Exception as e:
            print(f"Error fetching data: {str(e)}")
            return None

    def extract_download_link(self):
        download_link = dict()
        try:
            WebDriverWait(self.driver, 20).until(
                EC.presence_of_element_located((By.CLASS_NAME, "vertical-tabs__panel"))
            )
            
            # May need to wait for animation to complete
            time.sleep(2)
            
            # If URL doesn't contain #files, try clicking the "Files" tab to switch to file view
            if "#files" not in self.url:
                try:
                    files_tab = self.driver.find_element(By.XPATH, "//a[contains(text(), 'Files')]")
                    files_tab.click()
                    time.sleep(3)  # Wait for content to load after switching
                except Exception as e:
                    print(f"Error switching to Files tab: {str(e)}")
            
            # Get all file sections (Source Distributions and Built Distribution)
            vertical_tabs = self.driver.find_element(By.CLASS_NAME, "vertical-tabs__panel")
            all_file_divs = vertical_tabs.find_elements(By.CLASS_NAME, "file")
            
            print(f"Found {len(all_file_divs)} file sections")
            
            # Try each section in order (first Source Distributions, then Built Distribution)
            for section_index, file_div in enumerate(all_file_divs):
                print(f"Processing section {section_index + 1}...")
                
                # Check if this section has "No source distribution files available" message
                section_text = file_div.text
                if "No source distribution files available" in section_text:
                    print(f"Section {section_index + 1} has no files available, skipping to next section")
                    continue
                
                # Try to extract download links from this section
                try:
                    file_card = file_div.find_element(By.CLASS_NAME, 'card.file__card')
                    pkg_link = file_card.find_element(By.TAG_NAME, 'a').get_attribute('href')
                    pkg_name = file_card.find_element(By.TAG_NAME, 'a').text.strip()
                    download_link[pkg_name] = pkg_link
                    print(f"Found package: {pkg_name} -> {pkg_link}")
                except Exception as e:
                    print(f"Error processing section {section_index + 1}: {str(e)}")
                    continue
                
                # If we successfully found files in this section, we're done
                if download_link:
                    print(f"Successfully collected files from section {section_index + 1}")
                    break
            
            return download_link
        except Exception as e:
            print(f"Error extracting download link: {str(e)}")
            return download_link
        # Note: No longer quit driver here - it's managed by WebDriverManager

    def get_download_link(self):
        data = self.fetch_data()
        if data:
            return self.extract_download_link()
        return {}


# if __name__ == "__main__":
#     parser = PyPIPageParserWebDriver("https://pypi.org/project/aiohttp-openssl/#files")
#     print(parser.get_download_link())