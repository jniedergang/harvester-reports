from harvester_reports.rules.host_rules import HOST_RULES


def test_reserved_low_says_it_is_the_harvester_default_and_cites_the_issues():
    rule = {r.id: r for r in HOST_RULES}["HOST-RESERVED-LOW"]
    assert "Harvester" in rule.rationale and "default" in rule.rationale
    assert "https://github.com/harvester/harvester/issues/12523" in rule.references
    assert "https://github.com/harvester/harvester/issues/12269" in rule.references
    assert rule.fix.lower().startswith("lower the memory overcommit")
