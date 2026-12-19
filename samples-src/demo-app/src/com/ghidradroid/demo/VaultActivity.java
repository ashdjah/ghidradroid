package com.ghidradroid.demo;

import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;

/** Secondary screen, not exported. */
public class VaultActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        TextView label = new TextView(this);
        label.setText(R.string.vault_locked);
        setContentView(label);
    }
}
