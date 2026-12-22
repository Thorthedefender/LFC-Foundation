"""Deterministic acyclic explicit dependency assembly."""
from .errors import FrameworkError


def dependency_order(components, operations):
    if len(components) > 128 or len(operations)>128:
        raise FrameworkError("REGISTRY_LIMIT", "Component or operation registry limit exceeded.")
    for spec in components.values():
        for dep in spec.dependencies:
            if dep not in components:
                raise FrameworkError("DEPENDENCY_MISSING", "Required declared dependency absent.")
            if spec.required and not components[dep].required:
                raise FrameworkError("DEPENDENCY_OPTIONAL", "Required component cannot depend on optional component.")
    for spec in operations.values():
        if any(dep not in components for dep in spec.dependencies):
            raise FrameworkError("DEPENDENCY_MISSING", "Operation dependency absent.")
    order=[]
    visited=set()
    active=set()
    def visit(name):
        if name in active:
            raise FrameworkError("DEPENDENCY_CYCLE", "Cyclic component dependency.")
        if name in visited:
            return
        active.add(name)
        for dep in sorted(components[name].dependencies):
            visit(dep)
        active.remove(name)
        visited.add(name)
        order.append(name)
    for name in sorted(components):
        visit(name)
    return tuple(order)
