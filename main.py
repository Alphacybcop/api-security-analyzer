#!/usr/bin/env python3
from src.core.cli_parser import parse_cli_args
from src.core.orchestrator import orchestrate, print_results


def main() -> None:
    config = parse_cli_args()

    results = orchestrate(config)

    print_results(results, output_path=config.output)


if __name__ == "__main__":
    main()
