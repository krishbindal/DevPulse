"""Syntactic function metrics, not a maintainability score."""
import ast
from .static_python import MAX_SOURCE_BYTES, MAX_FINDINGS

def inspect_complexity(source):
    if not isinstance(source,str) or len(source.encode('utf-8'))>MAX_SOURCE_BYTES:
        raise ValueError('Unsupported source size.')
    tree=ast.parse(source)
    functions=[]
    total=0
    for fn in ast.walk(tree):
        if not isinstance(fn,(ast.FunctionDef,ast.AsyncFunctionDef)):
            continue
        total+=1
        complexity=1
        nesting=0
        stack=[(node,0) for node in fn.body]
        while stack:
            node,depth=stack.pop()
            if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef,ast.Lambda)):
                continue
            branch=isinstance(node,(ast.If,ast.For,ast.AsyncFor,ast.While,ast.Try,ast.With,ast.AsyncWith,ast.Match))
            if isinstance(node,(ast.If,ast.For,ast.AsyncFor,ast.While,ast.IfExp,ast.ExceptHandler)):
                complexity+=1
            elif isinstance(node,ast.BoolOp):
                complexity+=len(node.values)-1
            elif isinstance(node,ast.comprehension):
                complexity+=1+len(node.ifs)
            elif isinstance(node,ast.Match):
                complexity+=max(0,len(node.cases)-1)+sum(case.guard is not None for case in node.cases)
            next_depth=depth+int(branch)
            nesting=max(nesting,next_depth)
            stack.extend((child,next_depth) for child in ast.iter_child_nodes(node))
        lines=fn.end_lineno-fn.lineno+1
        functions.append({'line':fn.lineno,'end_line':fn.end_lineno,'lines':lines,'complexity_estimate':complexity,'control_nesting':nesting})
    functions.sort(key=lambda f:(-f['complexity_estimate'],-f['lines'],f['line']))
    return {'observed_functions':total,'functions':functions[:MAX_FINDINGS],'functions_truncated':total>MAX_FINDINGS,'scope':'Syntactic decision count estimate and control nesting; nested function bodies excluded from parent metrics.'}
