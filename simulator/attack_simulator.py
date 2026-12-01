import random
import requests

class AttackSimulator:
    """
    Generates controlled HTTP request samples
    for local ML-based intrusion detection testing.
    """

    def __init__(self):
        self.samples = {
            "Normal": [
                {
                    "method": "GET",
                    "url": "http://localhost:8080/tienda1/publico/index.jsp",
                    "body": ""
                },
                {
                    "method": "POST",
                    "url": "http://localhost:8080/tienda1/publico/entrar.jsp",
                    "body": "username=testuser&password=test123"
                }
            ],

            "SQL Injection": [
                {
                    "method": "GET",
                    "url": "http://localhost:8080/search.jsp?id=1%20OR%201=1",
                    "body": ""
                },
                {
                    "method": "GET",
                    "url": "http://localhost:8080/products.jsp?id=1%20UNION%20SELECT",
                    "body": ""
                }
            ],

            "Cross-Site Scripting": [
                {
                    "method": "GET",
                    "url": "http://localhost:8080/search.jsp?q=%3Cscript%3Ealert(1)%3C/script%3E",
                    "body": ""
                },
                {
                    "method": "POST",
                    "url": "http://localhost:8080/comment.jsp",
                    "body": "comment=%3Cscript%3Ealert(1)%3C/script%3E"
                }
            ],

            "Path Traversal": [
                {
                    "method": "GET",
                    "url": "http://localhost:8080/files.jsp?name=..%2F..%2Fetc%2Fpasswd",
                    "body": ""
                },
                {
                    "method": "GET",
                    "url": "http://localhost:8080/download.jsp?file=..%5C..%5Cwindows%5Cwin.ini",
                    "body": ""
                }
            ],

            "Command Injection": [
                {
                    "method": "GET",
                    "url": "http://localhost:8080/ping.jsp?host=localhost%3Bwhoami",
                    "body": ""
                },
                {
                    "method": "POST",
                    "url": "http://localhost:8080/execute.jsp",
                    "body": "command=localhost%26%26whoami"
                }
            ]
        }

    def get_categories(self):
        """Return all available simulation categories."""
        return list(self.samples.keys())

    def generate_request(self, category):
        """Generate one request from a selected category."""

        if category not in self.samples:
            raise ValueError("Invalid simulation category.")

        sample = random.choice(self.samples[category])

        # Return a copy so the original sample remains unchanged.
        return sample.copy()

    def generate_batch(self, category, count=1):
        """Generate multiple requests from one category."""

        if not isinstance(count, int) or isinstance(count, bool) or not 1 <= count <= 50:
            raise ValueError("Count must be between 1 and 50.")

        return [
            self.generate_request(category)
            for _ in range(count)
        ]

    
    def run_simulation(self, count_per_category=1):
        """
        Send generated samples to the local Flask detection API.
        No requests are sent to the simulated target URLs.
        """

        results = []
        api_url = "http://127.0.0.1:5000/api/detect"

        for category in self.get_categories():

            samples = self.generate_batch(
                category,
                count_per_category
            )

            for sample in samples:
                try:
                    response = requests.post(
                        api_url,
                        json=sample,
                        timeout=5
                    )

                    response.raise_for_status()

                    detection_result = response.json()

                    results.append({
                        "category": category,
                        "request": sample,
                        "detector_result": detection_result
                    })

                except requests.RequestException as error:
                    results.append({
                        "category": category,
                        "request": sample,
                        "error": str(error)
                    })

        summary = {}

        for category in self.get_categories():
            category_results = [
                result for result in results
                if result["category"] == category
            ]

            successful = [
                result for result in category_results
                if "detector_result" in result
            ]

            detected = [
                result for result in successful
                if result["detector_result"]["prediction"] == 1
            ]

            summary[category] = {
                "total": len(category_results),
                "successful": len(successful),
                "normal": sum(
                    r["detector_result"]["prediction"] == 0
                    for r in successful
                ),
                "anomalous": len(detected)
            }

        return {
            "results": results,
            "summary": summary
        }

