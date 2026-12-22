"""Check resource declarations and local references without contacting AWS."""

import re
from pathlib import Path

import yaml


def check(path):
    document = yaml.load(path.read_text(), Loader=yaml.BaseLoader)
    resources = document["Resources"]
    names = set(resources) | set(document.get("Parameters", {}))
    for resource in resources.values():
        if not resource["Type"].startswith("AWS::"):
            raise ValueError("invalid_resource_type")

    def reference(name):
        if name not in names and not name.startswith("AWS::"):
            raise ValueError("unknown_reference")

    def visit(node):
        if node.tag == "!Ref":
            reference(node.value)
        elif node.tag == "!GetAtt":
            if node.value.split(".")[0] not in resources:
                raise ValueError("unknown_resource")
        elif node.tag == "!Sub" and isinstance(node, yaml.ScalarNode):
            for name in re.findall(r"\$\{([^}]+)\}", node.value):
                reference(name.split(".")[0])
        elif node.tag == "!If" and node.value[0].value not in document.get("Conditions", {}):
            raise ValueError("unknown_condition")
        if isinstance(node, yaml.MappingNode):
            for _, value in node.value:
                visit(value)
        elif isinstance(node, yaml.SequenceNode):
            for item in node.value:
                visit(item)

    visit(yaml.compose(path.read_text()))
    print(path.name, len(resources), "resources verified")


if __name__ == "__main__":
    for template in ("database.yaml", "frontend.yaml"):
        check(Path("deploy/staging") / template)
