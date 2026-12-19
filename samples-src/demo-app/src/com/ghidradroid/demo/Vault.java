package com.ghidradroid.demo;

/**
 * Analysis target for GhidraDroid's demo APK.
 * It intentionally mixes loops, branches, packed and sparse switches,
 * arrays, fields, string builders and try/catch so every view has
 * something to show.
 */
public class Vault {

    private static int secretSeed = 1337;
    public static final String[] CODENAMES = { "raven", "cipher", "ledger", "harbor" };

    private String owner;
    private int balance;

    public Vault(String owner, int balance) {
        this.owner = owner;
        this.balance = balance;
    }

    public int add(int a, int b) {
        return a + b;
    }

    public static int factorial(int n) {
        int result = 1;
        for (int i = 2; i <= n; i++) {
            result *= i;
        }
        return result;
    }

    public String classify(int score) {
        if (score < 0) {
            return "invalid";
        } else if (score < 50) {
            return "low";
        } else if (score < 80) {
            return "medium";
        } else if (score < 100) {
            return "high";
        }
        return "perfect";
    }

    /** Packed switch: cases 1..4. */
    public String lookup(int code) {
        switch (code) {
            case 1:
                return "alpha";
            case 2:
                return "beta";
            case 3:
                return "gamma";
            case 4:
                return "delta";
            default:
                return "unknown";
        }
    }

    /** Sparse switch: far-apart case values. */
    public String keypad(int digit) {
        switch (digit) {
            case 10:
                return "asterisk";
            case 42:
                return "star";
            case 100:
                return "hundred";
            case 101:
                return "hundred-one";
            case 999:
                return "max";
            default:
                return "none";
        }
    }

    public String join(String[] parts, String sep) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < parts.length; i++) {
            if (i > 0) {
                sb.append(sep);
            }
            sb.append(parts[i]);
        }
        return sb.toString();
    }

    public int parseAmount(String text) throws IllegalArgumentException {
        try {
            int value = Integer.parseInt(text.trim());
            if (value < 0) {
                throw new IllegalArgumentException("amount must be positive");
            }
            return value;
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("bad amount: " + text, e);
        }
    }

    public int deposit(int amount) {
        if (amount <= 0) {
            return balance;
        }
        balance += amount + secretSeed;
        return balance;
    }

    public boolean withdraw(int amount) {
        if (amount <= 0 || amount > balance) {
            return false;
        }
        balance -= amount;
        return true;
    }

    public String describe() {
        String tier = classify(balance % 100);
        return owner + " holds " + balance + " units (" + tier + ")";
    }

    public String getOwner() {
        return owner;
    }

    public int getBalance() {
        return balance;
    }

    public static int checksum(String s) {
        int h = 0;
        for (int i = 0; i < s.length(); i++) {
            h = h * 31 + s.charAt(i);
        }
        return h;
    }

    public static boolean isStrong(String password) {
        if (password == null || password.length() < 8) {
            return false;
        }
        boolean hasDigit = false;
        boolean hasUpper = false;
        for (int i = 0; i < password.length(); i++) {
            char c = password.charAt(i);
            if (c >= '0' && c <= '9') {
                hasDigit = true;
            } else if (c >= 'A' && c <= 'Z') {
                hasUpper = true;
            }
        }
        return hasDigit && hasUpper;
    }

    public static String codename(int index) {
        if (index < 0 || index >= CODENAMES.length) {
            return "unknown";
        }
        return CODENAMES[index];
    }
}
