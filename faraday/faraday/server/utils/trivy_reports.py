from faraday_plugins.plugins.repo.trivy_json.plugin import TrivyJsonPlugin


TRIVY_PACKAGES_FIELD = 'trivy_affected_packages'


class VulnGuardTrivyPlugin(TrivyJsonPlugin):
    def create_vuln_image(self, vulnerability, host_id):
        item = vulnerability.node
        scores = item.get('CVSS') or item.get('cvss') or {}
        sources = [scores.get('nvd'), *scores.values()]
        vectors = {}
        for version in (2, 3, 4):
            key = f'V{version}Vector'
            vector = next((source[key] for source in sources
                           if isinstance(source, dict) and source.get(key)), None)
            vectors[f'cvss{version}'] = {'vector_string': vector} if vector else {}

        name = vulnerability.title or vulnerability.pkgname
        if vulnerability.title == 'security flaw':
            name = f'{vulnerability.pkgname}:{vulnerability.title}'
        vuln_id = self.createAndAddVulnToHost(
            host_id,
            name=name,
            desc=vulnerability.description,
            severity=vulnerability.severity,
            ref=vulnerability.references,
            cve=vulnerability.name,
            cwe=vulnerability.cwe,
            **vectors,
        )
        if vuln_id is None:
            return

        cached = self.get_from_cache(vuln_id)
        for version, vector in vectors.items():
            if vector and not cached[version]:
                cached[version] = vector

        if vulnerability.pkgname:
            package = {
                'name': vulnerability.pkgname,
                'installed_version': item.get('InstalledVersion') or '',
                'fixed_version': item.get('FixedVersion') or '',
            }
            packages = cached['custom_fields'].setdefault(TRIVY_PACKAGES_FIELD, [])
            if package not in packages:
                packages.append(package)
