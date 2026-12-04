from remi_sbom_enricher.merger import enrich_cyclonedx_bom


def test_enrich_deterministic_and_non_destructive():
    base_bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "version": 1,
        "components": [
            {
                "type": "library",
                "name": "cryptography",
                "version": "43.0.1",
                "purl": "pkg:pypi/cryptography@43.0.1",
            }
        ],
    }
    annotations = {
        "pkg:pypi/cryptography@43.0.1": {
            "remi:architectural-role": "crypto-auth",
            "rea:runtime-observed": "true",
            "rea:drift-status": "matched",
        }
    }

    enriched = enrich_cyclonedx_bom(base_bom, annotations)
    prop_names = [p["name"] for p in enriched["components"][0]["properties"]]

    assert prop_names == sorted(prop_names)
    assert "properties" not in base_bom["components"][0]
