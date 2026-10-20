"""
Pre-pull the Docker images used by the on-demand scanners so the first scan of
each tool doesn't pay the pull cost. Optional — images are also pulled lazily
the first time a tool runs.

    python manage.py pull_scanner_images
    python manage.py pull_scanner_images --only nuclei trivy
"""
from django.core.management.base import BaseCommand

from intergration.vulnerability.registry import TOOL_IMAGES
from intergration.vulnerability import docker_runner


class Command(BaseCommand):
    help = "Pre-pull scanner Docker images."

    def add_arguments(self, parser):
        parser.add_argument("--only", nargs="*", default=None,
                            help="Subset of tools to pull (default: all).")

    def handle(self, *args, **opts):
        if not docker_runner.docker_available():
            self.stderr.write(self.style.ERROR("Docker is not available on this host."))
            return
        only = set(opts["only"]) if opts["only"] else None
        for tool, image in TOOL_IMAGES.items():
            if only and tool not in only:
                continue
            self.stdout.write(f"Pulling {tool}: {image} …")
            res = docker_runner.ensure_image(image, pull_timeout=900)
            if res.get("ok"):
                self.stdout.write(self.style.SUCCESS(f"  ✓ {image}"))
            else:
                self.stderr.write(self.style.ERROR(f"  ✗ {res.get('error')}"))
        self.stdout.write(self.style.SUCCESS("Done."))
