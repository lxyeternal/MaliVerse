# MaliVerse API Documentation

Complete API reference for the MaliVerse platform.

## Base URLs

- **Backend API**: `http://localhost:20001/api`
- **Interactive Docs**: `http://localhost:20001/api/docs` (Swagger UI)
- **Alternative Docs**: `http://localhost:20001/api/redoc` (ReDoc)

---

## 🔐 Authentication

### Register
```http
POST /api/auth/register
Content-Type: application/json

{
  "email": "user@example.com",
  "password": "your_password",
  "full_name": "Your Name",
  "view_limit": 500  // optional, default: 500
}
```
**Description**: Register a new user account.

### Login
```http
POST /api/auth/login
Content-Type: application/x-www-form-urlencoded

username=user@example.com&password=your_password
```
**Description**: Login and receive JWT access token.

### Refresh Token
```http
POST /api/auth/refresh
Authorization: Bearer YOUR_JWT_TOKEN
```
**Description**: Refresh access token with sliding expiration.

### Get Current User
```http
GET /api/auth/me
Authorization: Bearer YOUR_JWT_TOKEN
```
**Description**: Get current authenticated user information.

---

## 🏥 Health Check

### API Health
```http
GET /api/health
```
**Description**: Check API health status.

### Root Endpoint
```http
GET /
```
**Description**: Get API information and available modules.

---

## 📊 Statistics

### Platform Statistics
```http
GET /api/statistics
```
**Description**: Get overall platform statistics including total threats, package manager distribution, confidence levels, and recent activity.

---

## 🔍 Threat Intelligence (IntelliRadar)

### List Threats
```http
GET /api/threats?page=1&page_size=10&sort_by=metadata.last_updated&sort_order=desc&package_manager=pypi&confidence_level=high&package_name=request&data_source=Checkmarx&date_from=2025-01-01&date_to=2025-12-31
Authorization: Bearer YOUR_JWT_TOKEN  // optional, increases view limit
```

**Query Parameters:**
- `page` (default: 1): Page number
- `page_size` (default: 10): Items per page
- `sort_by` (default: "metadata.last_updated"): Sort field
- `sort_order` (default: "desc"): Sort order (asc/desc)
- `package_manager` (optional): Filter by package manager (pypi, npm, etc.)
- `confidence_level` (optional): Filter by confidence (high, medium, low)
- `package_name` (optional): Filter by package name (partial match)
- `data_source` (optional): Filter by data source
- `date_from` (optional): Filter by date range start
- `date_to` (optional): Filter by date range end

**Authentication:**
- **Without login**: Max 200 items
- **With login**: Max 500 items (or user's view_limit)

**Description**: Get paginated list of threat intelligence with filtering and sorting options.

### Get Latest Threats
```http
GET /api/threats/latest
```
**Description**: Get the 10 most recently discovered threats.

### Get Threat Trends
```http
GET /api/threats/trends?package_manager=pypi
```

**Query Parameters:**
- `package_manager` (optional): Filter by package manager (pypi, npm)

**Description**: Get monthly threat discovery trends from 2020 to present.

### Get Threat Detail
```http
GET /api/threats/{threat_id}
Authorization: Bearer YOUR_JWT_TOKEN  // optional
```
**Description**: Get detailed information about a specific threat.

### Search Threats
```http
POST /api/threats/search
Authorization: Bearer YOUR_JWT_TOKEN  // optional
Content-Type: application/json

{
  "query": "malicious",
  "package_manager": "pypi",
  "confidence_level": "high",
  "date_from": "2025-01-01",
  "date_to": "2025-12-31",
  "attack_methods": ["typosquatting", "backdoor"]
}
```
**Description**: Search threats by keywords and filters.

### Query Package Details
```http
POST /api/packages/query
Authorization: Bearer YOUR_JWT_TOKEN  // optional
Content-Type: application/json

{
  "package_name": "request",
  "package_manager": "pypi",
  "package_versions": ["2.0.0"]  // optional
}
```
**Description**: Query specific package by name, manager, and optionally version.

### Public Package Security Check
```http
POST /api/public/package/check
Content-Type: application/json

{
  "package_name": "request",
  "package_manager": "pypi",
  "package_versions": ["2.0.0"]  // optional
}
```
**Description**: Public API for checking package security - **No authentication required**.

---

## 📋 Task Monitoring (IntelliRadar Pipeline)

### Dashboard Summary
```http
GET /api/tasks/dashboard/summary
```
**Description**: Get task execution summary for today, yesterday, and this week.

### Get Latest Tasks
```http
GET /api/tasks/latest?limit=10
```

**Query Parameters:**
- `limit` (default: 10, max: 100): Number of tasks to return

**Description**: Get recent task execution list.

### Get Running Tasks
```http
GET /api/tasks/running/current
```
**Description**: Get currently running tasks.

### Get Source Performance
```http
GET /api/tasks/statistics/sources?days=30
```

**Query Parameters:**
- `days` (default: 30, max: 90): Number of days to analyze

**Description**: Get performance statistics for each data source.

### Get Task Detail
```http
GET /api/tasks/{task_id}
```
**Description**: Get detailed information about a specific task.

### Get Tasks by Date
```http
GET /api/tasks/by-date/2025-10-26
```
**Description**: Get all tasks for a specific date (YYYY-MM-DD format).

### Get Task Statistics
```http
GET /api/tasks/statistics/overview?days=7
```

**Query Parameters:**
- `days` (default: 7, max: 90): Number of days to analyze

**Description**: Get task statistics overview for recent days.

---

## 🛡️ PyGuard Detection Results

### Get PyGuard Statistics
```http
GET /api/pyguard/statistics
```
**Description**: Get overall PyGuard detection statistics including total packages, malicious/benign/timeout/error counts, and total detections across all tools.

### List Packages
```http
GET /api/pyguard/packages?detection_flag=malicious&package_manager=pypi&min_risk_score=70&limit=100&skip=0
```

**Query Parameters:**
- `detection_flag` (optional): Filter by malicious/benign/timeout/error
- `package_manager` (optional): Filter by pypi/npm/maven
- `min_risk_score` (optional): Minimum risk score (0-100)
- `limit` (default: 100, max: 1000): Maximum results
- `skip` (default: 0): Skip N results (pagination)

**Description**: List packages with detection results.

### Get Package Full Report
```http
GET /api/pyguard/packages/{package_name}/{version}?package_manager=pypi
```

**Query Parameters:**
- `package_manager` (default: "pypi"): Package manager

**Description**: Get complete detection report for a specific package version, including results from all detection tools (bandit4mal, oss_detect_backdoor, yara, package_typosquatting, code_similarity, rag_llm).

### Get Package Versions
```http
GET /api/pyguard/packages/{package_name}?package_manager=pypi
```

**Query Parameters:**
- `package_manager` (default: "pypi"): Package manager

**Description**: Get all detected versions of a package.

### Get Malicious Packages
```http
GET /api/pyguard/malicious?limit=100&skip=0&min_risk_score=0
```

**Query Parameters:**
- `limit` (default: 100, max: 1000): Maximum results
- `skip` (default: 0): Skip N results
- `min_risk_score` (default: 0): Minimum risk score

**Description**: Get all malicious packages, sorted by risk score (highest first).

### Search Packages
```http
GET /api/pyguard/search?q=malicious&package_manager=pypi&limit=50
```

**Query Parameters:**
- `q` (required): Search query (package name, partial match)
- `package_manager` (optional): Filter by package manager
- `limit` (default: 50, max: 500): Maximum results

**Description**: Search packages by name (case-insensitive partial match).

### Get Tool Detections
```http
GET /api/pyguard/tools/{tool_name}/detections?result=1&limit=100&skip=0
```

**Path Parameters:**
- `tool_name`: Tool name (bandit4mal, oss_detect_backdoor, yara, package_typosquatting, code_similarity, rag_llm)

**Query Parameters:**
- `result` (optional): Filter by result (0=benign, 1=malicious, 2=timeout, 3=error)
- `limit` (default: 100, max: 1000): Maximum results
- `skip` (default: 0): Skip N results

**Description**: Get detection results from a specific tool.

### Get Recent Detections
```http
GET /api/pyguard/recent?hours=24&detection_flag=malicious&limit=100
```

**Query Parameters:**
- `hours` (default: 24, max: 168): Look back N hours
- `detection_flag` (optional): Filter by malicious/benign/timeout/error
- `limit` (default: 100, max: 1000): Maximum results

**Description**: Get recent detections within the last N hours, useful for monitoring new threats in real-time.

---

## 🔧 Error Responses

All endpoints follow a consistent error response format:

- **400 Bad Request**: Invalid request parameters
- **401 Unauthorized**: Not authenticated
- **403 Forbidden**: Access denied or viewing limit reached
- **404 Not Found**: Resource not found
- **500 Internal Server Error**: Internal server error

---

## 📝 Usage Examples

### Complete Workflow Example

```bash
# 1. Register a new user
curl -X POST http://localhost:20001/api/auth/register \
  -H "Content-Type: application/json" \
  -d '{
    "email": "analyst@example.com",
    "password": "SecurePass123!",
    "full_name": "Security Analyst"
  }'

# 2. Login to get JWT token
TOKEN=$(curl -X POST http://localhost:20001/api/auth/login \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "username=analyst@example.com&password=SecurePass123!" \
  | jq -r '.access_token')

# 3. Get platform statistics
curl http://localhost:20001/api/statistics

# 4. Query a specific package
curl -X POST http://localhost:20001/api/packages/query \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"package_name":"request","package_manager":"pypi"}'

# 5. Get PyGuard detection results
curl http://localhost:20001/api/pyguard/packages/malicious-pkg/1.0.0?package_manager=pypi

# 6. Get recent malicious packages
curl http://localhost:20001/api/pyguard/malicious?limit=10&min_risk_score=70
```

### Python SDK Example

```python
import requests

class MaliVerseClient:
    def __init__(self, base_url="http://localhost:20001"):
        self.base_url = base_url
        self.token = None
    
    def login(self, email, password):
        """Login and get JWT token"""
        response = requests.post(
            f"{self.base_url}/api/auth/login",
            data={"username": email, "password": password}
        )
        self.token = response.json()["access_token"]
    
    def get_statistics(self):
        """Get platform statistics"""
        return requests.get(f"{self.base_url}/api/statistics").json()
    
    def query_package(self, package_name, package_manager="pypi"):
        """Query specific package"""
        headers = {"Authorization": f"Bearer {self.token}"} if self.token else {}
        return requests.post(
            f"{self.base_url}/api/packages/query",
            json={"package_name": package_name, "package_manager": package_manager},
            headers=headers
        ).json()
    
    def get_pyguard_report(self, package_name, version, package_manager="pypi"):
        """Get PyGuard detection report"""
        return requests.get(
            f"{self.base_url}/api/pyguard/packages/{package_name}/{version}",
            params={"package_manager": package_manager}
        ).json()

# Usage
client = MaliVerseClient()
client.login("analyst@example.com", "SecurePass123!")
stats = client.get_statistics()
result = client.get_pyguard_report("malicious-pkg", "1.0.0")
```

---

## 📚 Additional Resources

- **Interactive Documentation**: http://localhost:20001/api/docs
- **Alternative Documentation**: http://localhost:20001/api/redoc

---

**Last Updated**: October 26, 2025
