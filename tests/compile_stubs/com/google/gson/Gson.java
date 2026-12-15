package com.google.gson;

/** Minimal compile-only test seam; production uses the pinned Gson dependency. */
public class Gson {
    public String toJson(Object value) { return "{}"; }
}
