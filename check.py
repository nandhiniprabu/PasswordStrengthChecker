'''
1. at least one upper case            - 15
2. at least one lower case            - 15
3. at least one digit number          - 10
4. at least one special character     - 15
5. no common password                 - 15
6. avoid repeated characters          - 10
    ex: aaa, 111 aaa395  
7. length greater then 12             - 20
'''
import re
import math
from repeated_password import common_repeated_passwords


class PasswordStrengthChecker:

    def __init__(self, password):
        self.password = password

    def __entropy(self):
        pool = 0

        if re.search(r"[a-z]", self.password):
            pool += 26
        if re.search(r"[A-Z]", self.password):
            pool += 26
        if re.search(r"[0-9]", self.password):
            pool += 10
        if re.search(r"[!@#$%^&*()_\-+={}|;:\"/?.><,]", self.password):
            pool += 32

        if pool == 0:
            return 0

        return len(self.password) * math.log2(pool)

    def __score(self):
        score = 0

        if len(self.password) >= 12:
            score += 20
        elif len(self.password) >= 8:
            score += 10

        if re.search(r"[A-Z]", self.password):
            score += 15

        if re.search(r"[a-z]", self.password):
            score += 15

        if re.search(r"[0-9]", self.password):
            score += 10

        if re.search(r"[!@#$%^&*()_\-+={}|;:\"/?.><,]", self.password):
            score += 15

        if not re.search(r"(.)\1{2,}", self.password):
            score += 10

        if self.password.lower() not in common_repeated_passwords:
            score += 15

        return min(score, 100)

    def __str__(self):
        return (
            f"Password: {self.password}\n"
            f"Entropy: {round(self.__entropy(), 2)}\n"
            f"Strength Score: {self.__score()}/100"
        )


if __name__ == "__main__":
    passwords = [
        "T!038Dfjkd4l",
        "Ak@21042004",
        "S!655260t",
        "ulArKo&t",
        "ArulkumaranS@07",
        "Password@123",
        '1234'
    ]

    for p in passwords:
        print(PasswordStrengthChecker(p))