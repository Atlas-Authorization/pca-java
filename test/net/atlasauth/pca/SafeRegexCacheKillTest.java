package net.atlasauth.pca;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

/** The bounded compiled-pattern cache: global entry cap, per-source admission, the heavy-program bypass and the re-check under the lock. */
class SafeRegexCacheKillTest {
    private static void inSource(String source, Runnable body) {
        SafeRegex.Budget.request(source).run(() -> { body.run(); return null; });
    }

    @Test void aSourceKeepsSeveralEntriesBelowItsCap() {
        inSource("kill-keep", () -> {
            SafeRegex.compileSafeRegexCached("kill-keep-one[0-9]");
            SafeRegex.compileSafeRegexCached("kill-keep-two[0-9]");
            SafeRegex.compileSafeRegexCached("kill-keep-three[0-9]");
        });
        assertTrue(SafeRegex.regexCacheHas("kill-keep-one[0-9]"));
        assertTrue(SafeRegex.regexCacheHas("kill-keep-two[0-9]"));
        assertTrue(SafeRegex.regexCacheHas("kill-keep-three[0-9]"));
    }

    @Test void theGlobalEntryCapIsExactlyEnforced() {
        int sources = 10, each = 52; // 520 entries > 512, each source below its own cap of 64
        for (int s = 0; s < sources; s++) {
            final int src = s;
            inSource("kill-cap-" + s, () -> {
                for (int i = 0; i < each; i++) SafeRegex.compileSafeRegexCached("killcap" + src + "_" + i + "z");
            });
        }
        assertEquals(SafeRegex.REGEX_CACHE_MAX_ENTRIES, SafeRegex.regexCacheSize());
        assertTrue(SafeRegex.regexCacheHas("killcap9_51z"), "the newest entry is admitted");
    }

    @Test void aProgramHeavierThanAnEighthOfTheWeightCapIsUsedButNeverCached() {
        StringBuilder cls = new StringBuilder("[");
        for (int i = 0; i < 100; i++) cls.append((char) (0x100 + 2 * i)); // 100 non-adjacent single-character ranges
        cls.append(']');
        String heavy = cls + "{64}" + cls + "{64}"; // 128 sets of 100 ranges, far above the 1/16 weight cap, under the 4096 instruction cap
        String light = "kill-light-[a-c]+";
        inSource("kill-heavy", () -> {
            SafeRegex.compileSafeRegexCached(light);
            SafeRegex.Compiled c = SafeRegex.compileSafeRegexCached(heavy);
            assertNotNull(c);
        });
        assertFalse(SafeRegex.regexCacheHas(heavy));
        assertTrue(SafeRegex.regexCacheHas(light), "a heavy program never evicts others");
    }

    @Test void aPatternCachedWhileTheSourceIsResolvedKeepsTheFirstEntry() {
        String pat = "kill-reentrant-[a-f]{2}";
        AtomicReference<SafeRegex.Compiled> inner = new AtomicReference<>();
        boolean[] entered = {false};
        SafeRegex.setRegexBudgetProvider(() -> {
            if (!entered[0]) {
                entered[0] = true;
                inner.set(SafeRegex.compileSafeRegexCached(pat));
            }
            return null;
        });
        SafeRegex.Compiled outer;
        try {
            outer = SafeRegex.compileSafeRegexCached(pat);
        } finally {
            SafeRegex.setRegexBudgetProvider(null);
        }
        assertNotNull(inner.get());
        assertNotSame(inner.get(), outer, "the outer call compiled its own program");
        assertSame(inner.get(), SafeRegex.compileSafeRegexCached(pat), "the cache keeps the entry admitted first");
    }

    @Test void withRegexBudgetRunsInsideTheGivenBudgetOrAFreshDocument() {
        SafeRegex.Budget spent = new SafeRegex.Budget();
        for (int i = 0; i <= SafeRegex.MAX_REGEX_EVALUATIONS_PER_DOCUMENT; i++) spent.charge("a", 1);
        assertFalse(SafeRegex.withRegexBudget(() -> SafeRegex.charge("a", 1), spent), "the explicit, spent budget governs");
        assertTrue(SafeRegex.withRegexBudget(() -> SafeRegex.charge("a", 1), null), "no budget: a fresh document");
    }
}
