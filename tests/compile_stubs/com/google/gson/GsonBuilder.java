package com.google.gson;

/** Minimal compile-only test seam; production uses the pinned Gson dependency. */
public class GsonBuilder {
    public GsonBuilder setPrettyPrinting() { return this; }
    public Gson create() { return new Gson(); }
}
