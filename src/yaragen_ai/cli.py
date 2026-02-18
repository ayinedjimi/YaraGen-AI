"""
YaraGen-AI - Command Line Interface
======================================

CLI for generating, analyzing, and validating YARA rules.

Author: Ayi NEDJIMI
Website: https://ayinedjimi-consultants.fr
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path
from typing import List

from yaragen_ai.analyzer import FileAnalyzer
from yaragen_ai.generator import YaraGenerator
from yaragen_ai.templates import list_categories
from yaragen_ai.validator import YaraValidator


def setup_logging(verbose: bool = False) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )


def cmd_generate(args: argparse.Namespace) -> int:
    """Generate a YARA rule."""
    gen = YaraGenerator(model=args.model)

    if args.description:
        rule = gen.generate_from_description(
            description=args.description,
            rule_name=args.name,
            author=args.author,
        )
    elif args.file:
        rule = gen.generate_from_file(
            file_path=args.file,
            rule_name=args.name,
            author=args.author,
        )
    elif args.behavior:
        rule = gen.generate_from_behavior(
            behaviors=args.behavior,
            rule_name=args.name,
            author=args.author,
        )
    elif args.ioc_hashes or args.ioc_domains or args.ioc_ips:
        rule = gen.generate_from_iocs(
            hashes=args.ioc_hashes,
            domains=args.ioc_domains,
            ips=args.ioc_ips,
            rule_name=args.name,
            author=args.author,
        )
    elif args.template:
        from yaragen_ai.templates import get_template_by_category
        from datetime import datetime

        template = get_template_by_category(args.template)
        if not template:
            print(f"[-] Unknown template: {args.template}")
            print(f"[*] Available: {', '.join(list_categories())}")
            return 1
        rule = template
        rule = rule.replace('{rule_name}', args.name or f'gen_{args.template}')
        rule = rule.replace('{author}', args.author)
        rule = rule.replace('{date}', datetime.utcnow().strftime('%Y-%m-%d'))
        rule = rule.replace('{description}', f'Auto-generated {args.template} detection rule')
    else:
        print("[-] Specify --description, --file, --behavior, --template, or IOC flags")
        return 1

    if args.output:
        Path(args.output).write_text(rule, encoding="utf-8")
        print(f"[+] Rule saved to {args.output}")
    else:
        print(rule)

    # Auto-validate if requested
    if args.validate:
        validator = YaraValidator()
        result = validator.validate(rule)
        print(f"\n[*] Validation: {'PASS' if result.is_valid else 'FAIL'} "
              f"(Quality: {result.quality_score:.0f}/100)")
        for issue in result.issues:
            prefix = {"error": "[-]", "warning": "[!]", "info": "[*]"}.get(
                issue.severity, "[*]"
            )
            print(f"  {prefix} {issue.message}")

    return 0


def cmd_analyze(args: argparse.Namespace) -> int:
    """Analyze a file for YARA rule generation."""
    analyzer = FileAnalyzer(min_string_length=args.min_string_length)

    for file_path in args.files:
        try:
            result = analyzer.analyze(file_path)
            summary = analyzer.generate_summary(result)
            print(summary)
            print()

            if args.generate:
                gen = YaraGenerator()
                rule = gen.generate_from_file(
                    file_path=file_path,
                    author=args.author,
                )
                print("Generated YARA Rule:")
                print("=" * 50)
                print(rule)

            if args.json_output:
                import dataclasses
                data = dataclasses.asdict(result)
                json_str = json.dumps(data, indent=2, default=str)
                Path(args.json_output).write_text(json_str, encoding="utf-8")
                print(f"[+] JSON analysis saved to {args.json_output}")

        except FileNotFoundError:
            print(f"[-] File not found: {file_path}")
        except Exception as exc:
            print(f"[-] Error analyzing {file_path}: {exc}")

    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    """Validate YARA rules."""
    validator = YaraValidator(benign_corpus_path=args.corpus)

    for rule_path in args.rules:
        try:
            result = validator.validate_file(rule_path)
            status = "PASS" if result.is_valid else "FAIL"
            print(f"[{'+'if result.is_valid else '-'}] {rule_path}: {status} "
                  f"(Quality: {result.quality_score:.0f}/100, "
                  f"FP Risk: {result.fp_risk}, "
                  f"Performance: {result.performance_rating})")

            if args.verbose:
                for issue in result.issues:
                    prefix = {
                        "error": "  [-]",
                        "warning": "  [!]",
                        "info": "  [*]",
                    }.get(issue.severity, "  [*]")
                    print(f"{prefix} {issue.message}")
                    if issue.suggestion:
                        print(f"      -> {issue.suggestion}")

        except FileNotFoundError:
            print(f"[-] Rule file not found: {rule_path}")

    return 0


def cmd_templates(args: argparse.Namespace) -> int:
    """List available templates."""
    categories = list_categories()
    print(f"[+] Available YARA rule templates ({len(categories)}):\n")
    for cat in categories:
        print(f"    - {cat}")
    print(f"\n[*] Usage: yaragen-ai generate --template <category> --name <rule_name>")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="yaragen-ai",
        description="YaraGen-AI: Intelligent YARA rule generator with AI",
    )
    parser.add_argument("-v", "--verbose", action="store_true")

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # generate
    p_gen = subparsers.add_parser("generate", help="Generate a YARA rule")
    p_gen.add_argument("-d", "--description", help="Natural language description")
    p_gen.add_argument("-f", "--file", help="File sample to analyze")
    p_gen.add_argument("-b", "--behavior", nargs="+", help="Behavioral indicators")
    p_gen.add_argument("-t", "--template", help="Template category")
    p_gen.add_argument("--ioc-hashes", nargs="+", help="IOC hashes")
    p_gen.add_argument("--ioc-domains", nargs="+", help="IOC domains")
    p_gen.add_argument("--ioc-ips", nargs="+", help="IOC IP addresses")
    p_gen.add_argument("-n", "--name", help="Rule name")
    p_gen.add_argument("-a", "--author", default="Ayi NEDJIMI")
    p_gen.add_argument("-o", "--output", help="Output file")
    p_gen.add_argument("--model", default="gpt-4", help="LLM model")
    p_gen.add_argument("--validate", action="store_true", help="Auto-validate")

    # analyze
    p_analyze = subparsers.add_parser("analyze", help="Analyze files")
    p_analyze.add_argument("files", nargs="+", help="Files to analyze")
    p_analyze.add_argument("-a", "--author", default="Ayi NEDJIMI")
    p_analyze.add_argument("-g", "--generate", action="store_true", help="Auto-generate rule")
    p_analyze.add_argument("-j", "--json-output", help="Save analysis as JSON")
    p_analyze.add_argument("--min-string-length", type=int, default=6)

    # validate
    p_validate = subparsers.add_parser("validate", help="Validate YARA rules")
    p_validate.add_argument("rules", nargs="+", help="YARA rule files")
    p_validate.add_argument("--corpus", help="Benign file corpus directory")
    p_validate.add_argument("-v", "--verbose", action="store_true", dest="verbose")

    # templates
    subparsers.add_parser("templates", help="List available templates")

    args = parser.parse_args()
    setup_logging(getattr(args, "verbose", False))

    if not args.command:
        parser.print_help()
        return 1

    commands = {
        "generate": cmd_generate,
        "analyze": cmd_analyze,
        "validate": cmd_validate,
        "templates": cmd_templates,
    }

    return commands[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
