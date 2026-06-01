with open('main.py', 'w') as f:
    f.write("""import argparse
import sys
import time

from rich.console import Console
from src.engine import assess_merchant
from src.output.reporter import print_report, save_json

console = Console()

def main():
    parser = argparse.ArgumentParser(description="Merchant Risk Assessment Engine")
    parser.add_argument("urls", nargs="*", help="URLs to scan")
    parser.add_argument("--no-external", action="store_true", help="Skip web search")
    parser.add_argument("--output", "-o", default="results", help="Output folder")
    args = parser.parse_args()

    urls = list(args.urls)

    if not urls:
        console.print("[yellow]No URLs provided.[/yellow]")
        sys.exit(0)

    if args.no_external:
        import src.external.correlator as _c
        _c.ANTHROPIC_API_KEY = ""

    console.rule("[bold blue]Merchant Risk Assessment Engine[/bold blue]")
    reports = []
    for i, url in enumerate(urls, 1):
        console.print(f"[bold][{i}/{len(urls)}] Scanning: {url}[/bold]")
        report = assess_merchant(url)
        print_report(report)
        reports.append(report)
        if i < len(urls):
            time.sleep(2)

    path = save_json(reports, args.output)
    console.print(f"[green]JSON report saved to {path}[/green]")

if __name__ == "__main__":
    main()
""")
print("Done - main.py written successfully")