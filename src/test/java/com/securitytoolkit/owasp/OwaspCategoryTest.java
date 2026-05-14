package com.securitytoolkit.owasp;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class OwaspCategoryTest {

    @Test
    void allCategoriesHaveCodeNameDescription() {
        for (OwaspCategory cat : OwaspCategory.values()) {
            assertNotNull(cat.getCode(), "Code should not be null for " + cat);
            assertNotNull(cat.getName(), "Name should not be null for " + cat);
            assertNotNull(cat.getDescription(), "Description should not be null for " + cat);
            assertTrue(cat.getCode().startsWith("A"), "Code should start with 'A' for " + cat);
        }
    }

    @Test
    void hasAllTenCategories() {
        assertEquals(10, OwaspCategory.values().length, "OWASP Top 10 should have exactly 10 categories");
    }

    @Test
    void codesAreUnique() {
        var codes = java.util.Arrays.stream(OwaspCategory.values())
                .map(OwaspCategory::getCode)
                .collect(java.util.stream.Collectors.toList());
        assertEquals(codes.size(), codes.stream().distinct().count(), "All codes should be unique");
    }
}
