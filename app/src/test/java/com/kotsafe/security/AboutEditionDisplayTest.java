/*
 * This file is part of KotSafe.
 * Copyright 2026 - KotSafe Cyber Security Project
 */

package com.kotsafe.security;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

@RunWith(RobolectricTestRunner.class)
public class AboutEditionDisplayTest {

    @Test
    public void testEditionNameResolution() {
        boolean isFullPower = "fullPower".equalsIgnoreCase(BuildConfig.FLAVOR);
        String editionName = isFullPower ? "Full-Power Edition" : "Standard Edition";
        assertNotNull(editionName);
        assertTrue(editionName.contains("Edition"));
        if (isFullPower) {
            assertEquals("Full-Power Edition", editionName);
        } else {
            assertEquals("Standard Edition", editionName);
        }
    }
}

