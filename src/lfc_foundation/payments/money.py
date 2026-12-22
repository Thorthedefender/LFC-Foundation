"""Exact synthetic allocation and explicit half-away-from-zero ratio policy."""
from ..values import Money, MAX_MINOR
from .errors import PaymentError


def round_ratio(amount:Money,numerator:int,denominator:int)->Money:
    if (type(amount) is not Money or type(numerator) is not int or type(denominator) is not int
        or not 0<=numerator<=MAX_MINOR or not 1<=denominator<=MAX_MINOR):
        raise PaymentError("MONEY_INPUT","Exact bounded integer ratio required.")
    n=abs(amount.amount_minor)*numerator
    q,r=divmod(n,denominator)
    if r*2>=denominator:q+=1
    if q>MAX_MINOR:raise PaymentError("MONEY_OVERFLOW","Rounded value exceeds contract range.")
    return Money(-q if amount.amount_minor<0 else q,amount.currency)


def allocate(total:Money,weights:tuple[int,...])->tuple[Money,...]:
    """Largest remainder allocation, tie by input order; nonnegative fixture total."""
    if (type(total) is not Money or total.amount_minor<0 or type(weights) is not tuple
        or not 1<=len(weights)<=1024 or not all(type(w) is int and 0<=w<=MAX_MINOR for w in weights)
        or not any(weights)):
        raise PaymentError("MONEY_INPUT","Nonnegative total and bounded positive weight sum required.")
    divisor=sum(weights)
    portions=[];remainders=[]
    for i,weight in enumerate(weights):
        q,r=divmod(total.amount_minor*weight,divisor)
        portions.append(q);remainders.append((r,i))
    residual=total.amount_minor-sum(portions)
    for _r,index in sorted(remainders,key=lambda pair:(-pair[0],pair[1]))[:residual]:
        portions[index]+=1
    return tuple(Money(portion,total.currency) for portion in portions)
