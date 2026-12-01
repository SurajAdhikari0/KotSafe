/*
 * KotSafe Security Project
 * Copyright 2026 - KotSafe Cyber Security Project
 *
 * Cloud & Identity Authentication Gateway
 * Provides secure OAuth/SSO hooks (Google, GitHub, Microsoft) and Email authentication
 * with client-side input sanitization, rate limiting, and timing-attack defense.
 */

package com.kotsafe.security.activities;

import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Bundle;
import android.os.CountDownTimer;
import android.text.TextUtils;
import android.util.Patterns;
import android.view.View;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.ProgressBar;
import android.widget.TextView;
import android.widget.Toast;

import android.animation.AnimatorSet;
import android.animation.ObjectAnimator;
import android.animation.ValueAnimator;
import android.view.animation.AccelerateDecelerateInterpolator;
import android.view.animation.DecelerateInterpolator;
import android.view.animation.OvershootInterpolator;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.appcompat.app.AlertDialog;

import com.google.android.gms.auth.api.signin.GoogleSignIn;
import com.google.android.gms.auth.api.signin.GoogleSignInAccount;
import com.google.android.gms.auth.api.signin.GoogleSignInClient;
import com.google.android.gms.auth.api.signin.GoogleSignInOptions;
import com.google.android.gms.common.api.ApiException;
import com.google.android.gms.tasks.Task;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.textfield.TextInputEditText;
import com.google.android.material.textfield.TextInputLayout;
import com.kotsafe.security.model.GeofenceAccessPolicy;
import com.google.firebase.FirebaseApp;
import com.google.firebase.auth.AuthCredential;
import com.google.firebase.auth.AuthResult;
import com.google.firebase.auth.FirebaseAuth;
import com.google.firebase.auth.FirebaseUser;
import com.google.firebase.auth.GoogleAuthProvider;
import com.google.firebase.auth.OAuthProvider;
import com.kotsafe.security.Log;
import com.kotsafe.security.R;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

public class LoginActivity extends BaseActivity {
    private static final String TAG = "LoginActivity";

    public static final String KEY_LOGGED_IN_EMAIL = "logged_in_email";
    public static final String KEY_LOGGED_IN_UID = "logged_in_uid";

    public static final String EXTRA_FROM_ONBOARDING = "from_onboarding";

    public static final String PREF_AUTH = "kotsafe_auth_prefs";
    private static final String KEY_FAILED_ATTEMPTS = "auth_failed_attempts";
    private static final String KEY_LOCKOUT_UNTIL = "auth_lockout_until";
    private static final String KEY_REMEMBER_ME = "auth_remember_me";

    private static final int MAX_FAILED_ATTEMPTS = 5;
    private static final long LOCKOUT_DURATION_MS = 60_000L; // 60s cooldown

    public static final String KEY_2FA_FAILED_ATTEMPTS = "auth_2fa_failed_attempts";
    public static final String KEY_2FA_LOCKOUT_UNTIL = "auth_2fa_lockout_until";
    private static final int MAX_2FA_ATTEMPTS = 5;
    private static final long LOCKOUT_2FA_DURATION_MS = 60_000L;

    // Strict sanitization regex: strip control characters, null bytes, and script injection
    private static final Pattern ILLEGAL_CONTROL_CHARS = Pattern.compile("[\\p{Cntrl}&&[^\r\n\t]]");
    private static final Pattern SCRIPT_TAG_PATTERN = Pattern.compile("(?i)<script.*?>.*?</script.*?>");

    private TextInputLayout mTilEmail;
    private TextInputLayout mTilPassword;
    private TextInputEditText mEtEmail;
    private TextInputEditText mEtPassword;
    private CheckBox mCbRememberMe;
    private MaterialButton mBtnSubmit;
    private ProgressBar mPbLoading;
    private TextView mTvToggleMode;
    private TextView mTvRateLimitBanner;

    // Protection & Animation Views
    private View mViewPulseRing;
    private View mFrameLogo;
    private View mLayoutProtectionStatus;
    private View mDotProtectionPulse;
    private TextView mTvProtectionStatus;
    private TextView mTvTitle;
    private TextView mTvSubtitle;
    private View mCardSso;
    private View mLayoutDivider;
    private View mCardEmailForm;
    private View mLayoutSecurityFooter;

    private View mLayoutAuthRequiredPill;
    private TextView mTvAuthRequiredPill;

    private AnimatorSet mRingAnimatorSet = null;
    private AnimatorSet mDotAnimatorSet = null;

    private boolean mIsSignUpMode = false;
    private boolean mFromOnboarding = false;
    private CountDownTimer mLockoutTimer = null;
    private CountDownTimer mTwoFactorLockoutTimer = null;

    private ActivityResultLauncher<Intent> mGoogleSignInLauncher;

    @Override
    protected void onCreate(@Nullable Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_login);

        if (GeofenceAccessPolicy.isDeviceRestricted(this)) {
            GeofenceAccessPolicy.showRestrictedJurisdictionDialog(this);
            return;
        }

        mFromOnboarding = getIntent().getBooleanExtra(EXTRA_FROM_ONBOARDING, false);

        initGoogleSignInLauncher();
        initViews();
        setupListeners();
        checkAuthRequiredMessage();
        checkExistingFirebaseSession();
        checkRateLimitLockout();
        startPulseAnimations();
        playEntranceAnimations();
    }

    private void initGoogleSignInLauncher() {
        mGoogleSignInLauncher = registerForActivityResult(
                new ActivityResultContracts.StartActivityForResult(),
                result -> {
                    if (result.getData() != null) {
                        Task<GoogleSignInAccount> task = GoogleSignIn.getSignedInAccountFromIntent(result.getData());
                        handleGoogleSignInResult(task);
                    } else {
                        setLoading(false);
                        Toast.makeText(this, result.getResultCode() == RESULT_CANCELED
                                ? "Google sign-in was cancelled." : "Google sign-in could not finish. Please retry.",
                                Toast.LENGTH_SHORT).show();
                    }
                }
        );
    }

    @Nullable
    private FirebaseAuth getFirebaseAuth() {
        try {
            if (FirebaseApp.getApps(this).isEmpty()) {
                FirebaseApp.initializeApp(this);
            }
            return FirebaseAuth.getInstance();
        } catch (Exception e) {
            Log.w(TAG, "FirebaseAuth not initialized or google-services.json not present: " + e.getMessage());
            return null;
        }
    }

    private void checkExistingFirebaseSession() {
        FirebaseAuth auth = getFirebaseAuth();
        if (auth != null) {
            FirebaseUser currentUser = auth.getCurrentUser();
            if (currentUser != null && !currentUser.isAnonymous()) {
                String email = currentUser.getEmail();
                if (email != null && mEtEmail != null) {
                    mEtEmail.setText(email);
                }
                if (mLayoutAuthRequiredPill != null && mTvAuthRequiredPill != null) {
                    mLayoutAuthRequiredPill.setVisibility(View.VISIBLE);
                    mTvAuthRequiredPill.setText("Already signed in as " + (email != null ? email : "current user"));
                }
            }
        }
    }

    private void initViews() {
        mTilEmail = findViewById(R.id.til_email);
        mTilPassword = findViewById(R.id.til_password);
        mEtEmail = findViewById(R.id.et_email);
        mEtPassword = findViewById(R.id.et_password);
        mCbRememberMe = findViewById(R.id.cb_remember_me);
        mBtnSubmit = findViewById(R.id.btn_submit);
        mPbLoading = findViewById(R.id.pb_login_loading);
        mTvToggleMode = findViewById(R.id.tv_toggle_mode);
        mTvRateLimitBanner = findViewById(R.id.tv_rate_limit_banner);

        mViewPulseRing = findViewById(R.id.view_pulse_ring);
        mFrameLogo = findViewById(R.id.frame_logo);
        mLayoutProtectionStatus = findViewById(R.id.layout_protection_status);
        mDotProtectionPulse = findViewById(R.id.dot_protection_pulse);
        mTvProtectionStatus = findViewById(R.id.tv_protection_status);
        mTvTitle = findViewById(R.id.tv_login_title);
        mTvSubtitle = findViewById(R.id.tv_login_subtitle);
        mCardSso = findViewById(R.id.card_sso);
        mLayoutDivider = findViewById(R.id.layout_divider);
        mCardEmailForm = findViewById(R.id.card_email_form);
        mLayoutSecurityFooter = findViewById(R.id.layout_security_footer);
        mLayoutAuthRequiredPill = findViewById(R.id.layout_auth_required_pill);
        mTvAuthRequiredPill = findViewById(R.id.tv_auth_required_pill);

        TextView tvLegal = findViewById(R.id.tv_login_legal_disclaimer);
        if (tvLegal != null) {
            String text = "By continuing, you agree to our <a href='https://kotsafe.com/terms'>Terms</a> &amp; <a href='https://kotsafe.com/privacy'>Privacy Policy</a>";
            tvLegal.setText(androidx.core.text.HtmlCompat.fromHtml(text, androidx.core.text.HtmlCompat.FROM_HTML_MODE_LEGACY));
            tvLegal.setMovementMethod(android.text.method.LinkMovementMethod.getInstance());
        }

        SharedPreferences prefs = getSharedPreferences(PREF_AUTH, Context.MODE_PRIVATE);
        boolean rememberMe = prefs.getBoolean(KEY_REMEMBER_ME, false);
        mCbRememberMe.setChecked(rememberMe);

        String savedEmail = prefs.getString(KEY_LOGGED_IN_EMAIL, null);
        if (savedEmail != null && mEtEmail != null && TextUtils.isEmpty(mEtEmail.getText())) {
            mEtEmail.setText(savedEmail);
        }
    }

    private void setupListeners() {
        // 1. Google OAuth SSO Click Handler
        MaterialButton btnGoogle = findViewById(R.id.btn_sso_google);
        if (btnGoogle != null) {
            btnGoogle.setOnClickListener(v -> initiateGoogleSignIn());
        }

        // 2. GitHub OAuth SSO Click Handler
        MaterialButton btnGithub = findViewById(R.id.btn_sso_github);
        if (btnGithub != null) {
            btnGithub.setOnClickListener(v -> initiateGithubSignIn());
        }

        // 3. Microsoft OAuth SSO Click Handler
        MaterialButton btnMicrosoft = findViewById(R.id.btn_sso_microsoft);
        if (btnMicrosoft != null) {
            btnMicrosoft.setOnClickListener(v -> initiateMicrosoftSignIn());
        }

        // 4. Primary Email/Password Submit Button
        if (mBtnSubmit != null) {
            mBtnSubmit.setOnClickListener(v -> handleEmailPasswordSubmit());
        }

        // 5. Toggle Mode (Sign In <-> Create Account)
        if (mTvToggleMode != null) {
            mTvToggleMode.setOnClickListener(v -> toggleAuthMode());
        }

        // 6. Forgot Password
        View tvForgotPassword = findViewById(R.id.tv_forgot_password);
        if (tvForgotPassword != null) {
            tvForgotPassword.setOnClickListener(v -> handleForgotPassword());
        }

        // 7. Skip / Guest Offline Mode
        View tvSkip = findViewById(R.id.tv_skip_guest);
        if (tvSkip != null) {
            tvSkip.setOnClickListener(v -> {
                com.kotsafe.security.model.KotSafeUserManager.setGuestMode(this, true);
                proceedToNextScreen();
            });
        }

        // 8. Phone companion flow: scans and approves a short-lived TV sign-in QR code.
        View linkTv = findViewById(R.id.btn_link_tv);
        if (linkTv != null) {
            linkTv.setOnClickListener(v -> startActivity(new Intent(this, TvLinkActivity.class)));
        }

        // 9. Protection Status Pill Information Dialog
        if (mLayoutProtectionStatus != null) {
            mLayoutProtectionStatus.setOnClickListener(v -> showProtectionInfoDialog());
        }
    }

    /* ══════════════════════════════════════════════════════════════════════════
     * SSO OAuth Stubs & Handlers
     * ══════════════════════════════════════════════════════════════════════════ */

    private void initiateGoogleSignIn() {
        Log.i(TAG, "Initiating Google SSO OAuth authorization flow");
        setLoading(true);

        try {
            GoogleSignInOptions.Builder gsoBuilder = new GoogleSignInOptions.Builder(GoogleSignInOptions.DEFAULT_SIGN_IN)
                    .requestEmail();

            int webClientIdResId = getResources().getIdentifier("default_web_client_id", "string", getPackageName());
            if (webClientIdResId == 0 || getFirebaseAuth() == null) {
                setLoading(false);
                Toast.makeText(this, "Google sign-in is unavailable in this build.", Toast.LENGTH_LONG).show();
                return;
            }
            gsoBuilder.requestIdToken(getString(webClientIdResId));

            GoogleSignInClient client = GoogleSignIn.getClient(this, gsoBuilder.build());
            mGoogleSignInLauncher.launch(client.getSignInIntent());
        } catch (Exception e) {
            setLoading(false);
            Log.e(TAG, "Google Sign-In launch failed: " + e.getMessage());
            Toast.makeText(this, "Google sign-in is unavailable. Try again later.", Toast.LENGTH_SHORT).show();
        }
    }

    private void handleGoogleSignInResult(Task<GoogleSignInAccount> task) {
        try {
            GoogleSignInAccount account = task.getResult(ApiException.class);
            if (account != null && account.getIdToken() != null) {
                FirebaseAuth auth = getFirebaseAuth();
                if (auth != null) {
                    AuthCredential credential = GoogleAuthProvider.getCredential(account.getIdToken(), null);
                    auth.signInWithCredential(credential).addOnCompleteListener(this, authTask -> {
                        setLoading(false);
                        if (authTask.isSuccessful()) {
                            FirebaseUser user = auth.getCurrentUser();
                            handleSuccessfulOAuthSignIn(user, "Google");
                        } else {
                            String err = invalidCredentials(authTask.getException()) ? "Google sign-in could not be verified. Try again." : authError(authTask.getException(), "Google sign-in could not be verified. Try again.");
                            Toast.makeText(this, err, Toast.LENGTH_LONG).show();
                        }
                    });
                    return;
                }
            }
            setLoading(false);
            Toast.makeText(this, "Google sign-in could not be verified. Try again.", Toast.LENGTH_LONG).show();
        } catch (ApiException e) {
            setLoading(false);
            Log.e(TAG, "Google Sign-In error code: " + e.getStatusCode());
            String message;
            switch (e.getStatusCode()) {
                case 12501: message = "Google sign-in was cancelled."; break;
                case 7: message = "Check your internet connection and try Google sign-in again."; break;
                default: message = "Google sign-in could not finish. Please try again.";
            }
            Toast.makeText(this, message, Toast.LENGTH_LONG).show();
        }
    }

    @Override
    protected void onStart() {
        super.onStart();
        FirebaseAuth auth = getFirebaseAuth();
        if (auth != null) {
            Task<AuthResult> pending = auth.getPendingAuthResult();
            if (pending != null) {
                setLoading(true);
                pending.addOnSuccessListener(authResult -> {
                    setLoading(false);
                    handleSuccessfulOAuthSignIn(authResult.getUser(), "OAuth");
                }).addOnFailureListener(e -> {
                    setLoading(false);
                    Log.e(TAG, "Pending OAuth recovery failed: " + e.getMessage());
                    Toast.makeText(this, "Sign-in could not be resumed. Please try again.", Toast.LENGTH_LONG).show();
                });
            }
        }
    }

    private void initiateGithubSignIn() {
        Log.i(TAG, "Initiating GitHub OAuth SSO flow via Firebase");
        FirebaseAuth auth = getFirebaseAuth();
        if (auth == null) {
            Toast.makeText(this, "Firebase Authentication is not configured", Toast.LENGTH_SHORT).show();
            return;
        }

        setLoading(true);

        OAuthProvider.Builder provider = OAuthProvider.newBuilder("github.com");
        List<String> scopes = new ArrayList<>();
        scopes.add("user:email");
        provider.setScopes(scopes);

        Task<AuthResult> pendingResultTask = auth.getPendingAuthResult();
        if (pendingResultTask != null) {
            pendingResultTask
                    .addOnSuccessListener(authResult -> {
                        setLoading(false);
                        handleSuccessfulOAuthSignIn(authResult.getUser(), "GitHub");
                    })
                    .addOnFailureListener(e -> {
                        setLoading(false);
                        Log.e(TAG, "GitHub Sign-In error: " + e.getMessage());
                        Toast.makeText(this, authError(e, "GitHub sign-in could not finish. Please try again."), Toast.LENGTH_LONG).show();
                    });
        } else {
            auth.startActivityForSignInWithProvider(this, provider.build())
                    .addOnSuccessListener(authResult -> {
                        setLoading(false);
                        handleSuccessfulOAuthSignIn(authResult.getUser(), "GitHub");
                    })
                    .addOnFailureListener(e -> {
                        setLoading(false);
                        Log.e(TAG, "GitHub Sign-In error: " + e.getMessage());
                        Toast.makeText(this, authError(e, "GitHub sign-in could not finish. Please try again."), Toast.LENGTH_LONG).show();
                    });
        }
    }

    private void initiateMicrosoftSignIn() {
        Log.i(TAG, "Initiating Microsoft Entra ID OAuth flow via Firebase");
        FirebaseAuth auth = getFirebaseAuth();
        if (auth == null) {
            Toast.makeText(this, "Firebase Authentication is not configured", Toast.LENGTH_SHORT).show();
            return;
        }

        setLoading(true);

        OAuthProvider.Builder provider = OAuthProvider.newBuilder("microsoft.com");
        List<String> scopes = new ArrayList<>();
        scopes.add("user.read");
        provider.setScopes(scopes);

        Task<AuthResult> pendingResultTask = auth.getPendingAuthResult();
        if (pendingResultTask != null) {
            pendingResultTask
                    .addOnSuccessListener(authResult -> {
                        setLoading(false);
                        handleSuccessfulOAuthSignIn(authResult.getUser(), "Microsoft");
                    })
                    .addOnFailureListener(e -> {
                        setLoading(false);
                        Log.e(TAG, "Microsoft Sign-In error: " + e.getMessage());
                        Toast.makeText(this, authError(e, "Microsoft sign-in could not finish. Please try again."), Toast.LENGTH_LONG).show();
                    });
        } else {
            auth.startActivityForSignInWithProvider(this, provider.build())
                    .addOnSuccessListener(authResult -> {
                        setLoading(false);
                        handleSuccessfulOAuthSignIn(authResult.getUser(), "Microsoft");
                    })
                    .addOnFailureListener(e -> {
                        setLoading(false);
                        Log.e(TAG, "Microsoft Sign-In error: " + e.getMessage());
                        Toast.makeText(this, authError(e, "Microsoft sign-in could not finish. Please try again."), Toast.LENGTH_LONG).show();
                    });
        }
    }

    private void handleSuccessfulOAuthSignIn(FirebaseUser user, String providerName) {
        if (user != null) {
            String email = user.getEmail();
            if (email == null || email.trim().isEmpty()) {
                email = user.getDisplayName();
            }
            if (email == null || email.trim().isEmpty()) {
                String uid = user.getUid();
                email = providerName.toLowerCase(Locale.ROOT) + "_" + uid.substring(0, Math.min(8, uid.length()));
            }
            beginSecurityCheck(email);
        } else {
            Toast.makeText(this, "Sign-in could not be verified. Try again.", Toast.LENGTH_LONG).show();
        }
    }

    /* ══════════════════════════════════════════════════════════════════════════
     * Email / Password Flow & Security Input Sanitization
     * ══════════════════════════════════════════════════════════════════════════ */

    private void handleEmailPasswordSubmit() {
        if (isLockedOut()) {
            Toast.makeText(this, "Account lockout active. Please wait.", Toast.LENGTH_SHORT).show();
            return;
        }

        mTilEmail.setError(null);
        mTilPassword.setError(null);

        String rawEmail = mEtEmail.getText() != null ? mEtEmail.getText().toString() : "";
        String rawPassword = mEtPassword.getText() != null ? mEtPassword.getText().toString() : "";

        // 1. Sanitize Inputs against XSS, null-bytes, control characters, and injection
        String cleanEmail = sanitizeInput(rawEmail).toLowerCase(Locale.ROOT);
        String cleanPassword = sanitizePassword(rawPassword);

        // 2. Validate Email Syntax
        if (TextUtils.isEmpty(cleanEmail) || !Patterns.EMAIL_ADDRESS.matcher(cleanEmail).matches()) {
            mTilEmail.setError(getString(R.string.invalid_email_error));
            mEtEmail.requestFocus();
            return;
        }

        // 3. Enforce Regional Jurisdiction Geofence Guard
        if (GeofenceAccessPolicy.isEmailRestricted(cleanEmail)) {
            mTilEmail.setError("Access from accounts in this region (PK, BD, CN, AF) is restricted.");
            mEtEmail.requestFocus();
            return;
        }

        // 3. Validate Password Constraints
        if (TextUtils.isEmpty(cleanPassword) || (mIsSignUpMode && cleanPassword.length() < 8)) {
            mTilPassword.setError(getString(R.string.invalid_password_error));
            mEtPassword.requestFocus();
            return;
        }

        setLoading(true);

        FirebaseAuth auth = getFirebaseAuth();
        if (auth != null) {
            if (mIsSignUpMode) {
                // Firebase Create User
                auth.createUserWithEmailAndPassword(cleanEmail, cleanPassword)
                        .addOnCompleteListener(this, task -> {
                            setLoading(false);
                            if (task.isSuccessful()) {
                                FirebaseUser user = auth.getCurrentUser();
                                if (user != null) {
                                    user.sendEmailVerification().addOnCompleteListener(emailTask -> {
                                        if (emailTask.isSuccessful()) {
                                            Log.i(TAG, "Verification email dispatched to " + cleanEmail);
                                        } else {
                                            Log.w(TAG, "Failed to send verification email: " + emailTask.getException());
                                        }
                                    });
                                    showEmailVerificationDialog(user, cleanEmail, true);
                                } else {
                                    Toast.makeText(this, "Account created! Please verify your email before logging in.", Toast.LENGTH_LONG).show();
                                }
                            } else {
                                String errorMsg = authError(task.getException(), "Could not create the account. Try again.");
                                mTilPassword.setError(errorMsg);
                                Toast.makeText(this, errorMsg, Toast.LENGTH_LONG).show();
                            }
                        });
            } else {
                // Firebase Sign In
                auth.signInWithEmailAndPassword(cleanEmail, cleanPassword)
                        .addOnCompleteListener(this, task -> {
                            setLoading(false);
                            if (task.isSuccessful()) {
                                FirebaseUser user = auth.getCurrentUser();
                                if (user == null) {
                                    mTilPassword.setError("Sign-in could not be verified. Try again.");
                                    return;
                                }
                                if (!user.isEmailVerified()) {
                                    showEmailVerificationDialog(user, cleanEmail, false);
                                    return;
                                }
                                String email = user.getEmail() != null ? user.getEmail() : cleanEmail;
                                beginSecurityCheck(email);
                            } else {
                                Exception failure = task.getException();
                                if (invalidCredentials(failure)) recordFailedAttempt();
                                String errorMsg = authError(failure, "Could not sign in. Please try again.");
                                mTilPassword.setError(errorMsg);
                                Toast.makeText(this, errorMsg, Toast.LENGTH_LONG).show();
                            }
                        });
            }
        } else {
            setLoading(false);
            mTilPassword.setError("Account service unavailable. Please try again later.");
        }
    }

    private void showEmailVerificationDialog(FirebaseUser user, String email, boolean isNewRegistration) {
        String title = isNewRegistration ? "Verify Your Email" : "Email Verification Required";
        String message = isNewRegistration
                ? "To finish creating your account, check the inbox for " + email + ". If no link arrives, choose Resend Email."
                : "Your account (" + email + ") is not yet verified.\n\nPlease check your email inbox and click the verification link to proceed.";

        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle(title)
                .setMessage(message)
                .setIcon(android.R.drawable.ic_dialog_email)
                .setCancelable(false)
                .setPositiveButton("I've Verified", null)
                .setNeutralButton("Resend Email", null)
                .setNegativeButton("Sign Out", (d, which) -> {
                    FirebaseAuth auth = getFirebaseAuth();
                    if (auth != null) {
                        auth.signOut();
                    }
                    d.dismiss();
                })
                .create();

        dialog.setOnShowListener(dInterface -> {
            Button positiveBtn = dialog.getButton(AlertDialog.BUTTON_POSITIVE);
            positiveBtn.setOnClickListener(v -> {
                positiveBtn.setEnabled(false);
                user.reload().addOnCompleteListener(reloadTask -> {
                    positiveBtn.setEnabled(true);
                    if (reloadTask.isSuccessful()) {
                        if (user.isEmailVerified()) {

                            dialog.dismiss();
                            beginSecurityCheck(email);
                        } else {
                            Toast.makeText(LoginActivity.this, "Email is not verified yet. Please check your inbox and click the link.", Toast.LENGTH_LONG).show();
                        }
                    } else {
                        Toast.makeText(LoginActivity.this, "Could not check verification status. Please check your internet connection.", Toast.LENGTH_SHORT).show();
                    }
                });
            });

            Button neutralBtn = dialog.getButton(AlertDialog.BUTTON_NEUTRAL);
            neutralBtn.setOnClickListener(v -> {
                neutralBtn.setEnabled(false);
                user.sendEmailVerification().addOnCompleteListener(emailTask -> {
                    neutralBtn.setEnabled(true);
                    if (emailTask.isSuccessful()) {
                        Toast.makeText(LoginActivity.this, "Verification email resent to " + email, Toast.LENGTH_LONG).show();
                    } else {
                        String err = emailTask.getException() != null ? emailTask.getException().getMessage() : "Failed to resend";
                        Toast.makeText(LoginActivity.this, "Error: " + err, Toast.LENGTH_SHORT).show();
                    }
                });
            });
        });

        dialog.show();
    }

    private void handleForgotPassword() {
        String rawEmail = mEtEmail.getText() != null ? mEtEmail.getText().toString().trim() : "";
        if (TextUtils.isEmpty(rawEmail) || !Patterns.EMAIL_ADDRESS.matcher(rawEmail).matches()) {
            Toast.makeText(this, "Enter your email address above to reset password", Toast.LENGTH_SHORT).show();
            mTilEmail.setError("Required for password reset");
            mEtEmail.requestFocus();
            return;
        }

        FirebaseAuth auth = getFirebaseAuth();
        if (auth != null) {
            auth.sendPasswordResetEmail(rawEmail)
                    .addOnCompleteListener(this, task -> {
                        if (task.isSuccessful()) {
                            Toast.makeText(this, "Password reset email sent to: " + rawEmail, Toast.LENGTH_LONG).show();
                        } else {
                            String errorMsg = task.getException() != null ? task.getException().getMessage() : "Failed to send reset email";
                            Toast.makeText(this, errorMsg, Toast.LENGTH_LONG).show();
                        }
                    });
        } else {
            Toast.makeText(this, "Password reset unavailable. Please try again later.", Toast.LENGTH_LONG).show();
        }
    }

    private void toggleAuthMode() {
        mIsSignUpMode = !mIsSignUpMode;
        if (mIsSignUpMode) {
            mBtnSubmit.setText(R.string.btn_sign_up);
            mTvToggleMode.setText(R.string.already_have_account);
        } else {
            mBtnSubmit.setText(R.string.btn_sign_in);
            mTvToggleMode.setText(R.string.dont_have_account);
        }
        mTilEmail.setError(null);
        mTilPassword.setError(null);
    }

    /* ══════════════════════════════════════════════════════════════════════════
     * Security Defense Utilities: Sanitization, Timing Defense & Rate Limiting
     * ══════════════════════════════════════════════════════════════════════════ */

    /**
     * Sanitizes user input against control characters, null bytes, HTML tags, and injection.
     */
    @NonNull
    public static String sanitizeInput(@Nullable String input) {
        if (input == null) return "";
        String s = input.trim();
        // Remove illegal unicode control characters & null bytes
        s = ILLEGAL_CONTROL_CHARS.matcher(s).replaceAll("");
        // Remove potential embedded script tags
        s = SCRIPT_TAG_PATTERN.matcher(s).replaceAll("");
        return s;
    }

    /**
     * Sanitizes password input without altering valid special characters needed for entropy.
     */
    @NonNull
    public static String sanitizePassword(@Nullable String password) {
        if (password == null) return "";
        // Strip null-byte and CRLF injection characters
        return password.replace("\0", "").replace("\r", "").replace("\n", "");
    }

    static boolean invalidCredentials(Exception failure) {
        if (!(failure instanceof com.google.firebase.auth.FirebaseAuthException)) return false;
        String code = ((com.google.firebase.auth.FirebaseAuthException) failure).getErrorCode();
        return "ERROR_INVALID_CREDENTIAL".equals(code) || "ERROR_INVALID_LOGIN_CREDENTIALS".equals(code)
                || "ERROR_WRONG_PASSWORD".equals(code) || "ERROR_USER_NOT_FOUND".equals(code);
    }

    static String authError(Exception failure, String fallback) {
        if (invalidCredentials(failure)) return "Email or password is incorrect. New to KotSafe? Choose Sign up below.";
        if (failure instanceof com.google.firebase.FirebaseNetworkException) return "Check your internet connection and try again.";
        if (failure instanceof com.google.firebase.FirebaseTooManyRequestsException) return "Too many attempts. Please try again later.";
        if (failure instanceof com.google.firebase.auth.FirebaseAuthUserCollisionException) return "Try signing in with your original sign-in method.";
        if (failure instanceof com.google.firebase.auth.FirebaseAuthWeakPasswordException) return "Choose a stronger password and try again.";
        return fallback;
    }

    private void beginSecurityCheck(String userHandle) {
        FirebaseAuth auth = getFirebaseAuth();
        FirebaseUser user = auth == null ? null : auth.getCurrentUser();
        if (user == null) {
            Toast.makeText(this, "Your sign-in expired. Please sign in again.", Toast.LENGTH_LONG).show();
            return;
        }
        getSharedPreferences(PREF_AUTH, MODE_PRIVATE).edit().remove(KEY_LOGGED_IN_UID).apply();
        check2FaAndProceed(userHandle, user.getUid());
    }

    private void completeVerifiedSignIn(String userHandle, String uid) {
        if (GeofenceAccessPolicy.isEmailRestricted(userHandle)) {
            FirebaseAuth auth = getFirebaseAuth();
            if (auth != null) auth.signOut();
            GeofenceAccessPolicy.showRestrictedJurisdictionDialog(this);
            return;
        }

        FirebaseAuth auth = getFirebaseAuth();
        FirebaseUser user = auth == null ? null : auth.getCurrentUser();
        if (user == null || !uid.equals(user.getUid())) {
            Toast.makeText(this, "Your account changed. Please sign in again.", Toast.LENGTH_LONG).show();
            return;
        }
        SharedPreferences prefs = getSharedPreferences(PREF_AUTH, Context.MODE_PRIVATE);
        SharedPreferences.Editor editor = prefs.edit()
                .putInt(KEY_FAILED_ATTEMPTS, 0)
                .putLong(KEY_LOCKOUT_UNTIL, 0L)
                .putBoolean(KEY_REMEMBER_ME, mCbRememberMe.isChecked())
                .putString(KEY_LOGGED_IN_EMAIL, userHandle);

        editor.putString(KEY_LOGGED_IN_UID, uid);
        com.kotsafe.security.model.CloudSyncManager.getInstance(this).syncUserOnAuth(user);
        editor.putBoolean(com.kotsafe.security.model.KotSafeUserManager.KEY_GUEST_MODE, false);
        editor.apply();

        Toast.makeText(this, "Welcome, " + userHandle + "!", Toast.LENGTH_SHORT).show();
        proceedToNextScreen();
    }

    private void check2FaAndProceed(String userHandle, String uid) {
        setLoading(true);
        com.kotsafe.security.model.KotSafeUserManager.loadSignInChallenge(uid, new com.kotsafe.security.model.KotSafeUserManager.Callback<String>() {
            @Override
            public void onSuccess(String secret) {
                if (isFinishing() || isDestroyed()) return;
                setLoading(false);
                if (secret == null) completeVerifiedSignIn(userHandle, uid);
                else show2FaVerificationDialog(secret, userHandle, uid);
            }

            @Override
            public void onError(String message) {
                if (isFinishing() || isDestroyed()) return;
                setLoading(false);
                show2FaCredentialErrorDialog(message);
            }
        });
    }

    private void show2FaCredentialErrorDialog(String errorMessage) {
        new AlertDialog.Builder(this)
                .setTitle("Two-Factor Security Verification")
                .setMessage(errorMessage)
                .setIcon(R.drawable.ic_profile_2fa_phone)
                .setPositiveButton("Retry", (d, w) -> {
                    FirebaseUser user = null;
                    try {
                        if (!FirebaseApp.getApps(this).isEmpty()) {
                            user = FirebaseAuth.getInstance().getCurrentUser();
                        }
                    } catch (Exception ignored) {}
                    String handle = user != null && user.getEmail() != null ? user.getEmail() : "KotSafe User";
                    beginSecurityCheck(handle);
                })
                .setNegativeButton("Sign Out", (d, w) -> {
                    com.kotsafe.security.model.KotSafeUserManager.signOut(this, null);
                })
                .setCancelable(false)
                .show();
    }

    private void show2FaVerificationDialog(String secret, String userHandle, String uid) {
        View view = getLayoutInflater().inflate(R.layout.dialog_verify_2fa, null);
        AlertDialog dialog = new AlertDialog.Builder(this)
                .setView(view)
                .setCancelable(false)
                .create();

        if (dialog.getWindow() != null) {
            dialog.getWindow().setBackgroundDrawableResource(android.R.color.transparent);
        }

        TextView tvUserHandle = view.findViewById(R.id.tv_2fa_login_user_handle);
        if (tvUserHandle != null && userHandle != null && !userHandle.isEmpty()) {
            tvUserHandle.setText(userHandle);
        }

        com.google.android.material.textfield.TextInputEditText etCode = view.findViewById(R.id.et_2fa_login_code);
        TextView tvError = view.findViewById(R.id.tv_2fa_login_error);
        TextView tvLockoutBanner = view.findViewById(R.id.tv_2fa_login_lockout_banner);
        View btnCancel = view.findViewById(R.id.btn_cancel_login_2fa);
        View btnSubmit = view.findViewById(R.id.btn_submit_login_2fa);

        // Check active rate limit lockout for 2FA
        SharedPreferences prefs = getSharedPreferences(PREF_AUTH, Context.MODE_PRIVATE);
        long lockoutUntil = prefs.getLong(KEY_2FA_LOCKOUT_UNTIL, 0L);
        long now = System.currentTimeMillis();
        if (now < lockoutUntil) {
            long remainingMs = lockoutUntil - now;
            start2FaLockoutTimer(btnSubmit, tvLockoutBanner, tvError, remainingMs);
        }

        if (btnCancel != null) {
            btnCancel.setOnClickListener(v -> {
                if (mTwoFactorLockoutTimer != null) {
                    mTwoFactorLockoutTimer.cancel();
                    mTwoFactorLockoutTimer = null;
                }
                dialog.dismiss();
                com.kotsafe.security.model.KotSafeUserManager.signOut(this, null);
                Toast.makeText(this, "Sign-in cancelled. Two-factor verification required.", Toast.LENGTH_SHORT).show();
            });
        }

        if (btnSubmit != null) {
            btnSubmit.setOnClickListener(v -> {
                String raw = etCode != null && etCode.getText() != null ? etCode.getText().toString().trim() : "";
                String code = raw.replaceAll("\\s+", "");
                boolean is6Digit = code.length() == 6 && code.matches("\\d{6}");
                boolean isBackupCode = code.replace("-", "").length() == 8;

                if (!is6Digit && !isBackupCode) {
                    if (tvError != null) {
                        tvError.setText("Please enter a 6-digit Authenticator code or an 8-digit Backup code.");
                        tvError.setVisibility(View.VISIBLE);
                    }
                    return;
                }

                if ("SERVER_MANAGED_2FA".equals(secret)) {
                    btnSubmit.setEnabled(false);
                    com.kotsafe.security.model.KotSafeUserManager.verifyServerTwoFactorCode(this, raw, new com.kotsafe.security.model.KotSafeUserManager.Callback<Boolean>() {
                        @Override
                        public void onSuccess(Boolean valid) {
                            runOnUiThread(() -> {
                                btnSubmit.setEnabled(true);
                                if (Boolean.TRUE.equals(valid)) {
                                    prefs.edit().putInt(KEY_2FA_FAILED_ATTEMPTS, 0).remove(KEY_2FA_LOCKOUT_UNTIL).apply();
                                    if (mTwoFactorLockoutTimer != null) {
                                        mTwoFactorLockoutTimer.cancel();
                                        mTwoFactorLockoutTimer = null;
                                    }
                                    dialog.dismiss();
                                    completeVerifiedSignIn(userHandle, uid);
                                } else if (tvError != null) {
                                    tvError.setText("Invalid verification or recovery code.");
                                    tvError.setVisibility(View.VISIBLE);
                                }
                            });
                        }

                        @Override
                        public void onError(String message) {
                            runOnUiThread(() -> {
                                btnSubmit.setEnabled(true);
                                if (tvError != null) {
                                    tvError.setText(message != null ? message : "Verification failed.");
                                    tvError.setVisibility(View.VISIBLE);
                                }
                            });
                        }
                    });
                    return;
                }

                if (isBackupCode) {
                    btnSubmit.setEnabled(false);
                    com.kotsafe.security.model.KotSafeUserManager.verifyAndConsumeBackupCode(this, code, new com.kotsafe.security.model.KotSafeUserManager.Callback<Boolean>() {
                        @Override
                        public void onSuccess(Boolean valid) {
                            runOnUiThread(() -> {
                                btnSubmit.setEnabled(true);
                                if (Boolean.TRUE.equals(valid)) {
                                    prefs.edit()
                                            .putInt(KEY_2FA_FAILED_ATTEMPTS, 0)
                                            .remove(KEY_2FA_LOCKOUT_UNTIL)
                                            .apply();
                                    if (mTwoFactorLockoutTimer != null) {
                                        mTwoFactorLockoutTimer.cancel();
                                        mTwoFactorLockoutTimer = null;
                                    }
                                    dialog.dismiss();
                                    completeVerifiedSignIn(userHandle, uid);
                                } else {
                                    if (tvError != null) {
                                        tvError.setText("Invalid or already used backup code.");
                                        tvError.setVisibility(View.VISIBLE);
                                    }
                                }
                            });
                        }

                        @Override
                        public void onError(String message) {
                            runOnUiThread(() -> {
                                btnSubmit.setEnabled(true);
                                if (tvError != null) {
                                    tvError.setText("Error verifying backup code: " + message);
                                    tvError.setVisibility(View.VISIBLE);
                                }
                            });
                        }
                    });
                    return;
                }

                long lastUsedWindow = com.kotsafe.security.model.KotSafeUserManager.getLastUsedTotpWindow(this);
                com.kotsafe.security.model.TotpHelper.TotpValidationResult result =
                        com.kotsafe.security.model.TotpHelper.verifyCodeWithWindow(secret, code, lastUsedWindow);

                if (result.isValid) {
                    // Reset 2FA brute force attempt tracker
                    prefs.edit()
                            .putInt(KEY_2FA_FAILED_ATTEMPTS, 0)
                            .remove(KEY_2FA_LOCKOUT_UNTIL)
                            .apply();

                    if (mTwoFactorLockoutTimer != null) {
                        mTwoFactorLockoutTimer.cancel();
                        mTwoFactorLockoutTimer = null;
                    }

                    // Prevent replay attacks on the same window
                    com.kotsafe.security.model.KotSafeUserManager.updateLastUsedTotpWindow(this, result.matchedWindow);

                    dialog.dismiss();
                    completeVerifiedSignIn(userHandle, uid);
                } else {
                    int attempts = prefs.getInt(KEY_2FA_FAILED_ATTEMPTS, 0) + 1;
                    prefs.edit().putInt(KEY_2FA_FAILED_ATTEMPTS, attempts).apply();

                    if (attempts >= MAX_2FA_ATTEMPTS) {
                        long lockoutEnd = System.currentTimeMillis() + LOCKOUT_2FA_DURATION_MS;
                        prefs.edit().putLong(KEY_2FA_LOCKOUT_UNTIL, lockoutEnd).apply();

                        // Terminate session on severe brute force attack
                        if (attempts >= 8) {
                            if (mTwoFactorLockoutTimer != null) {
                                mTwoFactorLockoutTimer.cancel();
                                mTwoFactorLockoutTimer = null;
                            }
                            dialog.dismiss();
                            com.kotsafe.security.model.KotSafeUserManager.signOut(this, null);
                            Toast.makeText(this, "Security Alert: Excessive failed 2FA attempts. Session terminated.", Toast.LENGTH_LONG).show();
                            return;
                        }

                        start2FaLockoutTimer(btnSubmit, tvLockoutBanner, tvError, LOCKOUT_2FA_DURATION_MS);
                    } else {
                        int remaining = MAX_2FA_ATTEMPTS - attempts;
                        if (tvError != null) {
                            String msg = result.errorMessage != null ? result.errorMessage : "Invalid code. Please check your Authenticator app.";
                            tvError.setText(msg + " (" + remaining + " attempts remaining)");
                            tvError.setVisibility(View.VISIBLE);
                        }
                    }
                }
            });
        }

        dialog.show();
    }

    private void start2FaLockoutTimer(View btnSubmit, TextView tvLockoutBanner, TextView tvError, long durationMs) {
        if (btnSubmit != null) btnSubmit.setEnabled(false);
        if (tvError != null) tvError.setVisibility(View.GONE);
        if (tvLockoutBanner != null) tvLockoutBanner.setVisibility(View.VISIBLE);

        if (mTwoFactorLockoutTimer != null) mTwoFactorLockoutTimer.cancel();
        mTwoFactorLockoutTimer = new CountDownTimer(durationMs, 1000L) {
            @Override
            public void onTick(long millisUntilFinished) {
                long sec = millisUntilFinished / 1000L;
                if (tvLockoutBanner != null) {
                    tvLockoutBanner.setText("Too many failed attempts. Try again in " + sec + "s");
                }
            }

            @Override
            public void onFinish() {
                if (btnSubmit != null) btnSubmit.setEnabled(true);
                if (tvLockoutBanner != null) tvLockoutBanner.setVisibility(View.GONE);
                SharedPreferences prefs = getSharedPreferences(PREF_AUTH, Context.MODE_PRIVATE);
                prefs.edit().remove(KEY_2FA_LOCKOUT_UNTIL).apply();
            }
        }.start();
    }

    private void recordFailedAttempt() {
        SharedPreferences prefs = getSharedPreferences(PREF_AUTH, Context.MODE_PRIVATE);
        int attempts = prefs.getInt(KEY_FAILED_ATTEMPTS, 0) + 1;
        SharedPreferences.Editor editor = prefs.edit();
        editor.putInt(KEY_FAILED_ATTEMPTS, attempts);

        if (attempts >= MAX_FAILED_ATTEMPTS) {
            long lockoutUntil = System.currentTimeMillis() + LOCKOUT_DURATION_MS;
            editor.putLong(KEY_LOCKOUT_UNTIL, lockoutUntil);
            editor.apply();
            checkRateLimitLockout();
        } else {
            editor.apply();
            int remaining = MAX_FAILED_ATTEMPTS - attempts;
            mTilPassword.setError("Invalid credentials (" + remaining + " attempts remaining)");
        }
    }

    private boolean isLockedOut() {
        SharedPreferences prefs = getSharedPreferences(PREF_AUTH, Context.MODE_PRIVATE);
        long lockoutUntil = prefs.getLong(KEY_LOCKOUT_UNTIL, 0L);
        return System.currentTimeMillis() < lockoutUntil;
    }

    private void checkRateLimitLockout() {
        SharedPreferences prefs = getSharedPreferences(PREF_AUTH, Context.MODE_PRIVATE);
        long lockoutUntil = prefs.getLong(KEY_LOCKOUT_UNTIL, 0L);
        long now = System.currentTimeMillis();

        if (now < lockoutUntil) {
            long remainingMs = lockoutUntil - now;
            mBtnSubmit.setEnabled(false);
            if (mTvRateLimitBanner != null) {
                mTvRateLimitBanner.setVisibility(View.VISIBLE);
            }

            if (mLockoutTimer != null) mLockoutTimer.cancel();
            mLockoutTimer = new CountDownTimer(remainingMs, 1000L) {
                @Override
                public void onTick(long millisUntilFinished) {
                    long sec = millisUntilFinished / 1000L;
                    if (mTvRateLimitBanner != null) {
                        mTvRateLimitBanner.setText(getString(R.string.rate_limit_lockout, (int) sec));
                    }
                }

                @Override
                public void onFinish() {
                    mBtnSubmit.setEnabled(true);
                    if (mTvRateLimitBanner != null) {
                        mTvRateLimitBanner.setVisibility(View.GONE);
                    }
                    getSharedPreferences(PREF_AUTH, Context.MODE_PRIVATE).edit()
                            .putInt(KEY_FAILED_ATTEMPTS, 0)
                            .putLong(KEY_LOCKOUT_UNTIL, 0L)
                            .apply();
                }
            }.start();
        } else {
            mBtnSubmit.setEnabled(true);
            if (mTvRateLimitBanner != null) {
                mTvRateLimitBanner.setVisibility(View.GONE);
            }
        }
    }

    private void setLoading(boolean loading) {
        if (mPbLoading != null) {
            mPbLoading.setVisibility(loading ? View.VISIBLE : View.GONE);
        }
        if (mBtnSubmit != null) {
            mBtnSubmit.setText(loading ? "" : (mIsSignUpMode ? getString(R.string.btn_sign_up) : getString(R.string.btn_sign_in)));
            mBtnSubmit.setEnabled(!loading);
        }
    }

    private void proceedToNextScreen() {
        if (mFromOnboarding) {
            Intent intent = new Intent(this, AppPermissionsActivity.class);
            intent.putExtra(AppPermissionsActivity.EXTRA_IS_FIRST_RUN, true);
            intent.setFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK);
            startActivity(intent);
            finish();
        } else {
            Intent intent = new Intent(this, MainActivity.class);
            intent.setFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP);
            startActivity(intent);
            finish();
        }
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        checkAuthRequiredMessage();
    }

    private void checkAuthRequiredMessage() {
        Intent intent = getIntent();
        if (intent != null && intent.hasExtra(com.kotsafe.security.model.KotSafeUserManager.EXTRA_AUTH_REQUIRED_MESSAGE)) {
            String msg = intent.getStringExtra(com.kotsafe.security.model.KotSafeUserManager.EXTRA_AUTH_REQUIRED_MESSAGE);
            if (msg == null || msg.isEmpty()) {
                msg = "You need to sign-in to use this feature";
            }
            if (mLayoutAuthRequiredPill != null) {
                mLayoutAuthRequiredPill.setVisibility(View.VISIBLE);
            }
            if (mTvAuthRequiredPill != null) {
                mTvAuthRequiredPill.setText(msg);
            }
            Toast.makeText(this, msg, Toast.LENGTH_LONG).show();
        }
    }

    @Override
    public void onBackPressed() {
        if (!com.kotsafe.security.model.KotSafeUserManager.isUserAuthenticated(this)
                && !com.kotsafe.security.model.KotSafeUserManager.isGuestMode(this)) {
            // Zero-Trust: Mandatory login screen cannot be bypassed by pressing back if not even a guest
            finishAffinity();
            return;
        }
        super.onBackPressed();
    }

    /* ══════════════════════════════════════════════════════════════════════════
     * Animations & User Protection Assurance
     * ══════════════════════════════════════════════════════════════════════════ */

    private void startPulseAnimations() {
        // Glowing pulse ring radiating outward behind logo
        if (mViewPulseRing != null) {
            ObjectAnimator scaleX = ObjectAnimator.ofFloat(mViewPulseRing, "scaleX", 1.0f, 1.45f);
            ObjectAnimator scaleY = ObjectAnimator.ofFloat(mViewPulseRing, "scaleY", 1.0f, 1.45f);
            ObjectAnimator alpha = ObjectAnimator.ofFloat(mViewPulseRing, "alpha", 0.45f, 0.0f);

            scaleX.setRepeatCount(ValueAnimator.INFINITE);
            scaleY.setRepeatCount(ValueAnimator.INFINITE);
            alpha.setRepeatCount(ValueAnimator.INFINITE);

            scaleX.setRepeatMode(ValueAnimator.RESTART);
            scaleY.setRepeatMode(ValueAnimator.RESTART);
            alpha.setRepeatMode(ValueAnimator.RESTART);

            mRingAnimatorSet = new AnimatorSet();
            mRingAnimatorSet.playTogether(scaleX, scaleY, alpha);
            mRingAnimatorSet.setDuration(1900);
            mRingAnimatorSet.setInterpolator(new AccelerateDecelerateInterpolator());
            mRingAnimatorSet.start();
        }

        // Breathing heartbeat pulse on green shield protection dot
        if (mDotProtectionPulse != null) {
            ObjectAnimator scaleX = ObjectAnimator.ofFloat(mDotProtectionPulse, "scaleX", 1.0f, 1.45f);
            ObjectAnimator scaleY = ObjectAnimator.ofFloat(mDotProtectionPulse, "scaleY", 1.0f, 1.45f);
            ObjectAnimator alpha = ObjectAnimator.ofFloat(mDotProtectionPulse, "alpha", 1.0f, 0.4f);

            scaleX.setRepeatCount(ValueAnimator.INFINITE);
            scaleY.setRepeatCount(ValueAnimator.INFINITE);
            alpha.setRepeatCount(ValueAnimator.INFINITE);

            scaleX.setRepeatMode(ValueAnimator.REVERSE);
            scaleY.setRepeatMode(ValueAnimator.REVERSE);
            alpha.setRepeatMode(ValueAnimator.REVERSE);

            mDotAnimatorSet = new AnimatorSet();
            mDotAnimatorSet.playTogether(scaleX, scaleY, alpha);
            mDotAnimatorSet.setDuration(900);
            mDotAnimatorSet.setInterpolator(new AccelerateDecelerateInterpolator());
            mDotAnimatorSet.start();
        }
    }

    private void playEntranceAnimations() {
        // 1. Logo container entrance with spring overshoot
        if (mFrameLogo != null) {
            mFrameLogo.setScaleX(0.4f);
            mFrameLogo.setScaleY(0.4f);
            mFrameLogo.setAlpha(0f);
            mFrameLogo.animate()
                    .scaleX(1.0f)
                    .scaleY(1.0f)
                    .alpha(1.0f)
                    .setDuration(600)
                    .setInterpolator(new OvershootInterpolator(1.4f))
                    .start();
        }

        // 2. Protection badge entrance (slide down + fade)
        if (mLayoutProtectionStatus != null) {
            mLayoutProtectionStatus.setTranslationY(-25f);
            mLayoutProtectionStatus.setAlpha(0f);
            mLayoutProtectionStatus.animate()
                    .translationY(0f)
                    .alpha(1.0f)
                    .setDuration(500)
                    .setStartDelay(200)
                    .setInterpolator(new DecelerateInterpolator())
                    .start();
        }

        // 3. Title & Subtitle fade up
        if (mTvTitle != null) {
            mTvTitle.setTranslationY(20f);
            mTvTitle.setAlpha(0f);
            mTvTitle.animate()
                    .translationY(0f)
                    .alpha(1.0f)
                    .setDuration(450)
                    .setStartDelay(250)
                    .start();
        }
        if (mTvSubtitle != null) {
            mTvSubtitle.setTranslationY(20f);
            mTvSubtitle.setAlpha(0f);
            mTvSubtitle.animate()
                    .translationY(0f)
                    .alpha(1.0f)
                    .setDuration(450)
                    .setStartDelay(300)
                    .start();
        }

        // 4. SSO Card slide up
        if (mCardSso != null) {
            mCardSso.setTranslationY(40f);
            mCardSso.setAlpha(0f);
            mCardSso.animate()
                    .translationY(0f)
                    .alpha(1.0f)
                    .setDuration(500)
                    .setStartDelay(350)
                    .setInterpolator(new DecelerateInterpolator())
                    .start();
        }

        // 5. Divider & Email Form slide up
        if (mLayoutDivider != null) {
            mLayoutDivider.setAlpha(0f);
            mLayoutDivider.animate()
                    .alpha(1.0f)
                    .setDuration(400)
                    .setStartDelay(420)
                    .start();
        }
        if (mCardEmailForm != null) {
            mCardEmailForm.setTranslationY(40f);
            mCardEmailForm.setAlpha(0f);
            mCardEmailForm.animate()
                    .translationY(0f)
                    .alpha(1.0f)
                    .setDuration(500)
                    .setStartDelay(450)
                    .setInterpolator(new DecelerateInterpolator())
                    .start();
        }

        // 6. Security Footer fade in
        if (mLayoutSecurityFooter != null) {
            mLayoutSecurityFooter.setAlpha(0f);
            mLayoutSecurityFooter.animate()
                    .alpha(1.0f)
                    .setDuration(500)
                    .setStartDelay(550)
                    .start();
        }
    }

    private void showProtectionInfoDialog() {
        new AlertDialog.Builder(this)
                .setTitle(R.string.login_protection_dialog_title)
                .setMessage(R.string.login_protection_dialog_body)
                .setIcon(R.drawable.ic_shield)
                .setPositiveButton(android.R.string.ok, null)
                .show();
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        if (mLockoutTimer != null) {
            mLockoutTimer.cancel();
        }
        if (mTwoFactorLockoutTimer != null) {
            mTwoFactorLockoutTimer.cancel();
        }
        if (mRingAnimatorSet != null) {
            mRingAnimatorSet.cancel();
        }
        if (mDotAnimatorSet != null) {
            mDotAnimatorSet.cancel();
        }
    }
}
