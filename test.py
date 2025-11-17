import feedparser
import time

def monitor_pypi_updates():
    feed_url = "https://pypi.org/rss/updates.xml"
    feed = feedparser.parse(feed_url)
    
    for entry in feed.entries:
        print(f"Package: {entry.title}")
        print(f"Link: {entry.link}")
        print(f"Published: {entry.published}")
        print("---")

# 定期轮询
while True:
    monitor_pypi_updates()
    time.sleep(3600)  # 每小时检查一次