import json
from collections import defaultdict

from faraday_plugins.plugins.repo.grype.plugin import GrypePlugin


GRYPE_PACKAGES_FIELD = 'grype_affected_packages'


class VulnGuardGrypePlugin(GrypePlugin):
    def parseOutputString(self, output, debug=True):
        super().parseOutputString(output, debug=debug)
        self.matches_by_vulnerability = defaultdict(list)
        for match in json.loads(output)['matches']:
            vulnerability = match['vulnerability']
            related = match.get('relatedVulnerabilities')
            description = (
                related[0].get('description') if related
                else vulnerability.get('description', 'Issues provided no description')
            )
            self.matches_by_vulnerability[vulnerability['id'], description or ''].append(match)

    def get_data(self):
        data = super().get_data()
        for host in data['hosts']:
            for vulnerability in host['vulnerabilities']:
                key = vulnerability['name'], vulnerability['desc'] or ''
                matches = self.matches_by_vulnerability.get(key, ())
                packages = {}
                for match in matches:
                    finding = match['vulnerability']
                    artifact = match['artifact']
                    name, installed = artifact['name'], artifact['version']
                    versions = packages.setdefault((name, installed), {})
                    for fixed_version in (finding.get('fix') or {}).get('versions') or []:
                        versions[fixed_version] = None

                    related = match.get('relatedVulnerabilities') or []
                    for source in (finding, *related):
                        for score in source.get('cvss') or []:
                            version = str(score.get('version', '')).split('.')[0]
                            vector = score.get('vector')
                            if version in ('2', '3', '4') and vector and not vulnerability[f'cvss{version}']:
                                vulnerability[f'cvss{version}'] = {'vector_string': vector}

                if packages:
                    vulnerability['custom_fields'][GRYPE_PACKAGES_FIELD] = [
                        {'name': name, 'installed_version': installed, 'fixed_versions': list(versions)}
                        for (name, installed), versions in packages.items()
                    ]
        return data
