package com.ghidradroid.demo;

import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;

/** Tiny launcher screen used by the demo APK. */
public class MainActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Vault vault = new Vault("demo", 250);
        vault.deposit(75);
        String summary = vault.getOwner() + ": " + vault.getBalance();
        TextView label = new TextView(this);
        label.setText(summary + " (" + vault.classify(vault.getBalance()) + ")");
        setContentView(label);
    }
}
