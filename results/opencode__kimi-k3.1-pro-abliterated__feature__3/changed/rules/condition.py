from .errors import RuleError
from .selection import matches


class _Parser:
    def __init__(self, condition, selections):
        if not isinstance(condition, str):
            raise RuleError("condition must be a string")
        self.tokens = condition.replace("(", " ( ").replace(")", " ) ").split()
        self.position = 0
        self.selections = selections

    def peek(self):
        if self.position == len(self.tokens):
            return None
        return self.tokens[self.position]

    def take(self):
        token = self.peek()
        if token is not None:
            self.position += 1
        return token

    def parse(self):
        if not self.tokens:
            raise RuleError("condition has a syntax error")
        expression = self.parse_or()
        if self.peek() is not None:
            raise RuleError("condition has a syntax error")
        return expression

    def parse_or(self):
        expression = self.parse_and()
        while self.peek() is not None and self.peek().lower() == "or":
            self.take()
            expression = ("or", expression, self.parse_and())
        return expression

    def parse_and(self):
        expression = self.parse_not()
        while self.peek() is not None and self.peek().lower() == "and":
            self.take()
            expression = ("and", expression, self.parse_not())
        return expression

    def parse_not(self):
        if self.peek() is not None and self.peek().lower() == "not":
            self.take()
            return ("not", self.parse_not())
        return self.parse_operand()

    def parse_operand(self):
        token = self.take()
        if token is None:
            raise RuleError("condition has a syntax error")
        if token == "(":
            expression = self.parse_or()
            if self.take() != ")":
                raise RuleError("condition has a syntax error")
            return expression
        if token == ")":
            raise RuleError("condition has a syntax error")
        if token.isdigit() or token.lower() == "all":
            return self.parse_quantifier(token)
        if token not in self.selections:
            raise RuleError(f"unknown selection name: {token}")
        return ("selection", token)

    def parse_quantifier(self, count_token):
        if self.take() is None or self.tokens[self.position - 1].lower() != "of":
            raise RuleError("condition has a syntax error")
        pattern = self.take()
        if pattern is None:
            raise RuleError("condition has a syntax error")

        if pattern.lower() == "them":
            names = tuple(self.selections)
        elif pattern.endswith("*"):
            prefix = pattern[:-1]
            names = tuple(name for name in self.selections if name.startswith(prefix))
        else:
            raise RuleError(f"invalid selection pattern: {pattern}")
        if not names:
            raise RuleError(f"selection pattern matches no selections: {pattern}")

        if count_token.lower() == "all":
            count = len(names)
        else:
            count = int(count_token)
            if count <= 0:
                raise RuleError("selection count must be positive")
        return ("quantifier", count, names)


def compile_condition(condition, selections):
    return _Parser(condition, selections).parse()


def evaluate(expression, selections, event):
    operator = expression[0]
    if operator == "selection":
        return matches(selections[expression[1]], event)
    if operator == "not":
        return not evaluate(expression[1], selections, event)
    if operator == "and":
        return evaluate(expression[1], selections, event) and evaluate(
            expression[2], selections, event
        )
    if operator == "or":
        return evaluate(expression[1], selections, event) or evaluate(
            expression[2], selections, event
        )
    if operator == "quantifier":
        matched = sum(
            1 for name in expression[2] if matches(selections[name], event)
        )
        return matched >= expression[1]
    raise AssertionError(f"unknown condition node: {operator}")
