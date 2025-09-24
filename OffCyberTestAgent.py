import whois
import dns.resolver
import requests
from textwrap import dedent
from typing import Iterator
from dotenv import load_dotenv
from agno.utils.log import logger
from agno.workflow import Workflow
from agno.agent import Agent
import os
import openai
from agno.models.openai import OpenAIChat  # ✅ Import du bon modèle
from agno.utils.pprint import pprint_run_response
from tools import (
    check_security_headers,
    check_common_directories,
    find_js_urls,
    check_robots_txt,
    check_sitemap,
    check_env_exposure,
    check_server_header,
    check_http_redirect,
    check_github_mentions,
)

load_dotenv()
os.environ["OPENAI_API_KEY"] = ""
openai.api_key = os.environ["OPENAI_API_KEY"]
def extract_domain(url: str) -> str:
    """Extract domain from a full URL."""
    return url.split("//")[-1].split("/")[0]

def get_whois(domain: str) -> str:
    try:
        w = whois.whois(domain)
        return "\n".join(f"{k}: {v}" for k, v in w.items())
    except Exception as e:
        return f"WHOIS lookup failed: {e}"

def get_dns_records(domain: str) -> str:
    try:
        answers = dns.resolver.resolve(domain, 'A')
        return "\n".join(rdata.address for rdata in answers)
    except Exception as e:
        return f"DNS lookup failed: {e}"

def get_http_headers(domain: str) -> str:
    url = f"https://{domain}"
    try:
        response = requests.head(url, timeout=5)
        headers = response.headers
        return "\n".join(f"{k}: {v}" for k, v in headers.items())
    except Exception as e:
        return f"HTTP header fetch failed: {e}"


class OffensiveCybersecurityTester(Workflow):
    # ✅ Utilisation d'OpenAIChat
    recon_agent: Agent = Agent(
        name='Recon Agent',
        model=OpenAIChat(id='gpt-4o'),  # ✅ modèle correct
        description=dedent("""
            Gather detailed information about the target URL to understand its environment and potential vulnerabilities.
            This agent performs passive reconnaissance by collecting public data without interacting aggressively with the target.
        """),
        instructions=dedent("""
            You are a Recon Agent. You will receive reconnaissance data about a target domain.
            Your tasks:
            1. Analyze the WHOIS, DNS, and any available metadata.
            2. Categorize the target (e-commerce, blog, SaaS, API, login portal, etc.).
            3. Identify notable or suspicious findings.
            4. Suggest specific types of tests to be safely conducted later.
        """),
    )

    test_agent: Agent = Agent(
        name='Test Agent',
        model=OpenAIChat(id='gpt-4o'),  # ✅ modèle correct
        description=dedent("""
            You are a Test Agent. You will receive recommended tests to conduct on the target domain.
        """),
        instructions=dedent("""
            You are the Tester Agent in an offensive cybersecurity workflow.
            Only run tools recommended by Recon Agent.
            Return which tools were used/skipped, a summary of findings, and a security risk score.
        """),
        tools=[
            check_security_headers,
            check_common_directories,
            find_js_urls,
            check_robots_txt,
            check_sitemap,
            check_env_exposure,
            check_server_header,
            check_http_redirect,
            check_github_mentions,
        ],
    )

    def run(self, domain: str) -> Iterator:
        domain = extract_domain(domain)
        whois_info = get_whois(domain)
        dns_records = get_dns_records(domain)
        http_headers = get_http_headers(domain)

        full_context = f"""
        Domain: {domain}
        WHOIS info:
        {whois_info}
        DNS records:
        {dns_records}
        HTTP headers:
        {http_headers}
        """

        logger.info(f'Running Recon for domain: {domain}')
        recon_response = self.recon_agent.run(full_context)

        if not recon_response:
            print("❌ Could not get Recon analysis.")
            return

        logger.info('Testing the target domain')
        return self.test_agent.run(recon_response)


if __name__ == '__main__':
    from rich.prompt import Prompt

    workflow = OffensiveCybersecurityTester()
    domain = Prompt.ask("Enter the domain to test")
    response = workflow.run(domain=domain)
    pprint_run_response(response, markdown=True)
