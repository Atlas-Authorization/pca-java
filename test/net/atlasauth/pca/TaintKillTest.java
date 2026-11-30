package net.atlasauth.pca;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** Taint labels: id agreement in the join, ref classification, and the labelled result's fault and fallback paths. */
class TaintKillTest {
    static Map<String, Object> prov(Object refs) { return Issue.obj("trusted_refs", refs); }

    static Taint.LabelContext ctx(Taint.TrustedInputRegistry r, java.util.function.Predicate<String> g) { return new Taint.LabelContext(r, g); }

    /** A web label carrying a marker field, so the join returning it as is differs from the bare {kind}. */
    static Map<String, Object> withId(Object id) { return Issue.obj("kind", "web", "m", 1L, "id", id); }

    static Map<String, Object> noId() { return Issue.obj("kind", "web", "m", 1L); }

    static void joins(Map<String, Object> a, Map<String, Object> b, boolean keepsA, String why) {
        Object r = Taint.joinLabel(a, b);
        if (keepsA) assertSame(a, r, why);
        else {
            assertNotSame(a, r, why);
            assertEquals(Issue.obj("kind", "web"), r, why);
        }
    }

    @Test void aMissingIdAgreesOnlyWithAMissingId() {
        joins(noId(), Issue.obj("kind", "web"), true, "none and none");
        joins(noId(), Issue.obj("kind", "web", "id", "x"), false, "none and a value");
        joins(withId("x"), Issue.obj("kind", "web"), false, "a value and none");
        joins(noId(), Issue.obj("kind", "web", "id", null), false, "none and an explicit null");
        joins(withId(null), Issue.obj("kind", "web"), false, "an explicit null and none");
    }

    @Test void anExplicitNullIdAgreesOnlyWithAnExplicitNull() {
        joins(withId(null), Issue.obj("kind", "web", "id", null), true, "null and null");
        joins(withId(null), Issue.obj("kind", "web", "id", "x"), false, "null and a value");
        joins(withId("x"), Issue.obj("kind", "web", "id", null), false, "a value and null");
    }

    @Test void numericIdsCompareByValueAndNeverWithANonNumber() {
        joins(withId(1L), Issue.obj("kind", "web", "id", 1), true, "long and int");
        joins(withId(1L), Issue.obj("kind", "web", "id", 1.0), true, "long and double");
        joins(withId(0.0), Issue.obj("kind", "web", "id", -0.0), true, "zero and negative zero");
        joins(withId(1L), Issue.obj("kind", "web", "id", 2L), false, "1 and 2");
        joins(withId(2L), Issue.obj("kind", "web", "id", 1L), false, "2 and 1");
        joins(withId(1L), Issue.obj("kind", "web", "id", "1"), false, "number and string");
        joins(withId("1"), Issue.obj("kind", "web", "id", 1L), false, "string and number");
    }

    @Test void otherIdsCompareByEquals() {
        joins(withId("x"), Issue.obj("kind", "web", "id", new String("x")), true, "equal strings");
        joins(withId("a"), Issue.obj("kind", "web", "id", "b"), false, "different strings");
        joins(withId(true), Issue.obj("kind", "web", "id", true), true, "equal booleans");
        joins(withId(true), Issue.obj("kind", "web", "id", false), false, "different booleans");
    }

    @Test void aLabelThatIsNotAMapHasNoIdAndTiesAsTheWorstRank() {
        assertEquals("foo", Taint.joinLabel("foo", "bar"));
        joins(noId(), Issue.obj("kind", "web"), true, "map and map without ids");
        assertEquals(Issue.obj("kind", "web"), Taint.joinLabel(Issue.obj("kind", "web", "id", "x"), Issue.obj("kind", "web", "id", "y")));
    }

    @Test void aNullLabelThrowsWhenTheRanksTie() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> Taint.joinLabel(null, null));
        assertEquals("Cannot convert undefined or null to object", e.getMessage());
        assertThrows(IllegalArgumentException.class, () -> Taint.joinLabel(Issue.obj("kind", "agent"), null));
    }

    @Test void classifyRefNeedsARegistryOnlyForARealRef() {
        assertEquals(Taint.top(), Taint.classifyRef(null, ctx(null, null)));
        assertEquals(Taint.top(), Taint.classifyRef("", ctx(null, null)));
        assertEquals(Taint.top(), Taint.classifyRef(5, ctx(null, null)));
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> Taint.classifyRef("r", ctx(null, null)));
        assertEquals("Cannot read properties of undefined (reading 'lookup')", e.getMessage());
    }

    @Test void classifyRefReturnsAVouchedLevelAsIsAndIgnoresAnUnknownKind() {
        Map<String, Object> vouched = Issue.obj("kind", "tool", "id", "t");
        assertSame(vouched, Taint.classifyRef("r", ctx(d -> vouched, n -> true)));
        Map<String, Object> bogus = Issue.obj("kind", "bogus");
        assertEquals(Issue.obj("kind", "first_party"), Taint.classifyRef("r", ctx(d -> bogus, n -> true)));
        assertEquals(Issue.obj("kind", "agent", "id", "r"), Taint.classifyRef("r", ctx(d -> bogus, n -> false)));
        assertEquals(Issue.obj("kind", "agent", "id", "r"), Taint.classifyRef("r", ctx(d -> null, null)));
        assertEquals(Issue.obj("kind", "first_party"), Taint.classifyRef("r", ctx(d -> null, n -> true)));
        assertEquals(Issue.obj("kind", "agent", "id", "r"), Taint.classifyRef("r", ctx(d -> null, n -> { throw new IllegalStateException("x"); })));
    }

    @Test void classifyRefCarriesTheRefAsIdUpToOneHundredTwentyEightCharacters() {
        String at = "a".repeat(128), over = "a".repeat(129);
        assertEquals(Issue.obj("kind", "agent", "id", at), Taint.classifyRef(at, ctx(d -> null, null)));
        assertEquals(Issue.obj("kind", "agent"), Taint.classifyRef(over, ctx(d -> null, null)));
    }

    @Test void computeTaintFailsClosedWithoutARegistry() {
        assertEquals("taint: no trusted-input registry", Taint.computeTaint(prov(List.of("a")), null).get("reason"));
        assertEquals("taint: no trusted-input registry", Taint.computeTaint(prov(List.of("a")), ctx(null, null)).get("reason"));
        Map<String, Object> ok = Taint.computeTaint(prov(List.of()), ctx(d -> null, null));
        assertEquals(Boolean.TRUE, ok.get("valid"));
    }

    @Test void computeTaintKeepsAVouchedLabelRebuiltAsKindAndOwnId() {
        Map<String, Object> noIdLabel = Issue.obj("kind", "tool", "extra", 1L);
        Map<String, Object> r = Taint.computeTaint(prov(List.of("a")), ctx(d -> noIdLabel, n -> true));
        Map<?, ?> first = (Map<?, ?>) ((List<?>) r.get("refs")).get(0);
        assertEquals(Issue.obj("kind", "tool"), first.get("label"));
        assertFalse(((Map<?, ?>) first.get("label")).containsKey("id"));

        Map<String, Object> idLabel = Issue.obj("kind", "tool", "id", "t", "extra", 1L);
        Map<?, ?> second = (Map<?, ?>) ((List<?>) Taint.computeTaint(prov(List.of("a")), ctx(d -> idLabel, null)).get("refs")).get(0);
        assertEquals(Issue.obj("kind", "tool", "id", "t"), second.get("label"));

        Map<String, Object> nullId = Issue.obj("kind", "tool", "id", null);
        Map<?, ?> third = (Map<?, ?>) ((List<?>) Taint.computeTaint(prov(List.of("a")), ctx(d -> nullId, null)).get("refs")).get(0);
        assertTrue(((Map<?, ?>) third.get("label")).containsKey("id"));
    }

    static Object labelOf(Taint.TrustedInputRegistry reg, java.util.function.Predicate<String> g, String ref) {
        Map<String, Object> r = Taint.computeTaint(prov(List.of(ref)), ctx(reg, g));
        assertEquals(Boolean.TRUE, r.get("valid"));
        return ((Map<?, ?>) ((List<?>) r.get("refs")).get(0)).get("label");
    }

    @Test void computeTaintFallsBackToTheGraphThenToAgent() {
        Map<String, Object> bogus = Issue.obj("kind", "bogus");
        assertEquals(Issue.obj("kind", "first_party"), labelOf(d -> bogus, n -> true, "r"));
        assertEquals(Issue.obj("kind", "agent", "id", "r"), labelOf(d -> bogus, n -> false, "r"));
        assertEquals(Issue.obj("kind", "agent", "id", "r"), labelOf(d -> null, null, "r"));
        assertEquals(Issue.obj("kind", "first_party"), labelOf(d -> null, n -> true, "r"));
        assertEquals(Issue.obj("kind", "agent", "id", "r"), labelOf(d -> null, n -> { throw new IllegalStateException("x"); }, "r"));
        assertEquals(Issue.obj("kind", "agent"), labelOf(d -> null, n -> false, "a".repeat(129)));
        assertEquals(Issue.obj("kind", "tool"), labelOf(d -> Issue.obj("kind", "tool"), n -> true, "r"));
    }

    @Test void computeTaintReportsAnEvaluationErrorWithItsMessageOrUnknown() {
        Map<String, Object> withMsg = Taint.computeTaint(prov(List.of("a")), ctx(d -> { throw new IllegalStateException("boom"); }, null));
        assertEquals(Boolean.FALSE, withMsg.get("valid"));
        assertEquals("taint: evaluation error (fail closed): boom", withMsg.get("reason"));
        Map<String, Object> noMsg = Taint.computeTaint(prov(List.of("a")), ctx(d -> { throw new IllegalStateException(); }, null));
        assertEquals("taint: evaluation error (fail closed): unknown", noMsg.get("reason"));
    }

    @Test void onlyTheFiveLevelNamesAreLevels() {
        for (String l : Taint.LEVELS) assertTrue(Taint.isTaintLevel(l), l);
        assertFalse(Taint.isTaintLevel("bogus"));
        assertFalse(Taint.isTaintLevel(null));
        assertFalse(Taint.isTaintLevel(3));
        assertFalse(Taint.isTaintLevel(new ArrayList<Object>()));
    }
}
