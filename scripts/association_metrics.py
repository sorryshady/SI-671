"""Association metrics over reusable collections of group-profile baskets."""

from collections.abc import Collection


def _itemset(items):
    if isinstance(items, (str, bytes)):
        raise ValueError("itemsets and baskets must not be bare strings")
    try:
        return frozenset(items)
    except TypeError as error:
        raise ValueError("items must be an iterable of hashable values") from error


def _counts(transactions, itemsets):
    if isinstance(transactions, (str, bytes)) or not isinstance(transactions, Collection) or not transactions:
        raise ValueError("transactions must be a nonempty reusable collection")
    if any(not isinstance(basket, Collection) for basket in transactions):
        raise ValueError("each basket must be a reusable collection")
    baskets = [_itemset(basket) for basket in transactions]
    return len(baskets), [sum(items <= basket for basket in baskets) for items in itemsets]


def support(transactions, items):
    """Fraction of all baskets containing the nonempty itemset, including empty baskets in N."""
    items = _itemset(items)
    if not items:
        raise ValueError("itemset must be nonempty")
    total, (count,) = _counts(transactions, [items])
    return count / total


def _rule_counts(transactions, antecedent, consequent):
    left, right = _itemset(antecedent), _itemset(consequent)
    if not left or not right or left & right:
        raise ValueError("rule sides must be nonempty and disjoint")
    return _counts(transactions, [left, right, left | right])


def confidence(transactions, antecedent, consequent):
    """P(consequent | antecedent); undefined if the antecedent never occurs."""
    _, (left, _, joint) = _rule_counts(transactions, antecedent, consequent)
    if not left:
        raise ValueError("confidence is undefined when antecedent count is zero")
    return joint / left


def lift(transactions, antecedent, consequent):
    """Joint frequency relative to independence; undefined if either marginal is zero."""
    total, (left, right, joint) = _rule_counts(transactions, antecedent, consequent)
    if not left or not right:
        raise ValueError("lift is undefined when either marginal count is zero")
    return total * joint / (left * right)
