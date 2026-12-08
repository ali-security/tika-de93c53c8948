/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tika.parser;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.List;
import java.util.Set;

import org.apache.tika.detect.Detector;
import org.apache.tika.exception.TikaException;
import org.apache.tika.extractor.EmbeddedDocumentExtractor;
import org.apache.tika.extractor.ParsingEmbeddedDocumentExtractor;
import org.apache.tika.metadata.Metadata;
import org.apache.tika.mime.MediaType;
import org.apache.tika.sax.BasicContentHandlerFactory;
import org.apache.tika.sax.XHTMLContentHandler;
import org.junit.Test;
import org.xml.sax.ContentHandler;
import org.xml.sax.SAXException;
import org.xml.sax.helpers.DefaultHandler;

/**
 * Tests that the {@link RecursiveParserWrapper} limits the nesting depth
 * of embedded documents, so that a document that contains itself over and
 * over again (e.g. a zip or gzip quine) can not cause a stack overflow
 * (CVE-2019-10094).
 */
public class RecursiveParserWrapperMaxDepthTest {

    private static final MediaType NESTING_TYPE = MediaType.application("x-tika-test-nesting");

    /**
     * Embedded depth at which embedded documents are not parsed anymore.
     */
    private static final int MAX_DEPTH = 100;

    private static final String MAX_DEPTH_MESSAGE = "Max embedded depth reached: " + MAX_DEPTH;

    /**
     * Deepest nesting level that is still parsed: the container document
     * is level 0, the embedded document at the max depth is not parsed anymore.
     */
    private static final int DEEPEST_LEVEL = MAX_DEPTH - 1;

    /**
     * Nesting without end, like a quine.
     */
    private static final int UNBOUNDED = -1;

    /**
     * A quine must not overflow the stack: the embedded document at the max
     * depth is not parsed and records the max depth as embedded exception.
     */
    @Test(timeout = 60000)
    public void testUnboundedNestingStopsAtMaxDepth() throws Exception {
        NestingParser parser = new NestingParser(UNBOUNDED, 1);
        RecursiveParserWrapper wrapper = newWrapper(parser, true);
        wrapper.parse(nestingStream(), new DefaultHandler(), new Metadata(), new ParseContext());
        assertStoppedAtMaxDepth(parser, wrapper.getMetadata());
    }

    @Test(timeout = 60000)
    public void testUnboundedNestingNotCatchingEmbeddedExceptions() throws Exception {
        NestingParser parser = new NestingParser(UNBOUNDED, 1);
        RecursiveParserWrapper wrapper = newWrapper(parser, false);
        try {
            wrapper.parse(nestingStream(), new DefaultHandler(), new Metadata(), new ParseContext());
            fail("max embedded depth should have been reached");
        } catch (SAXException e) {
            assertMaxDepthReached(e);
        }
        assertEquals(DEEPEST_LEVEL, parser.maxLevel);
        //only the container document
        assertEquals(1, wrapper.getMetadata().size());
    }

    @Test(timeout = 60000)
    public void testUnboundedNestingAutoDetectParser() throws Exception {
        NestingParser parser = new NestingParser(UNBOUNDED, 1);
        RecursiveParserWrapper wrapper = newWrapper(
                new AutoDetectParser(new FixedDetector(), parser), true);
        wrapper.parse(nestingStream(), new DefaultHandler(), new Metadata(), new ParseContext());
        assertStoppedAtMaxDepth(parser, wrapper.getMetadata());
    }

    /**
     * With an {@link AutoDetectParser} the CompositeParser of each container
     * wraps the exception thrown from within the embedded document into a
     * TikaException.
     */
    @Test(timeout = 60000)
    public void testUnboundedNestingAutoDetectParserNotCatchingEmbeddedExceptions() throws Exception {
        NestingParser parser = new NestingParser(UNBOUNDED, 1);
        RecursiveParserWrapper wrapper = newWrapper(
                new AutoDetectParser(new FixedDetector(), parser), false);
        try {
            wrapper.parse(nestingStream(), new DefaultHandler(), new Metadata(), new ParseContext());
            fail("max embedded depth should have been reached");
        } catch (SAXException e) {
            assertMaxDepthReached(e);
        } catch (TikaException e) {
            assertMaxDepthReached(e);
        }
        assertEquals(DEEPEST_LEVEL, parser.maxLevel);
        assertEquals(1, wrapper.getMetadata().size());
    }

    /**
     * The real-world wiring of a quine: an {@link AutoDetectParser} and the
     * embedded documents handed out through the {@link EmbeddedDocumentExtractor}.
     */
    @Test(timeout = 60000)
    public void testUnboundedNestingEmbeddedDocumentExtractor() throws Exception {
        NestingParser parser = new NestingParser(UNBOUNDED, 1);
        parser.useEmbeddedDocumentExtractor = true;
        RecursiveParserWrapper wrapper = newWrapper(
                new AutoDetectParser(new FixedDetector(), parser), true);
        wrapper.parse(nestingStream(), new DefaultHandler(), new Metadata(), new ParseContext());
        assertStoppedAtMaxDepth(parser, wrapper.getMetadata());
    }

    /**
     * Nesting just below the max depth is still parsed completely.
     */
    @Test(timeout = 60000)
    public void testNestingBelowMaxDepth() throws Exception {
        NestingParser parser = new NestingParser(DEEPEST_LEVEL, 1);
        RecursiveParserWrapper wrapper = newWrapper(parser, true);
        wrapper.parse(nestingStream(), new DefaultHandler(), new Metadata(), new ParseContext());
        assertEquals(DEEPEST_LEVEL, parser.maxLevel);
        List<Metadata> metadataList = wrapper.getMetadata();
        assertEquals(DEEPEST_LEVEL + 1, metadataList.size());
        assertEquals(0, countEmbeddedExceptions(metadataList));
    }

    @Test(timeout = 60000)
    public void testShallowNestingUnaffected() throws Exception {
        NestingParser parser = new NestingParser(5, 1);
        RecursiveParserWrapper wrapper = newWrapper(parser, true);
        wrapper.parse(nestingStream(), new DefaultHandler(), new Metadata(), new ParseContext());
        assertEquals(5, parser.maxLevel);
        List<Metadata> metadataList = wrapper.getMetadata();
        assertEquals(6, metadataList.size());
        assertEquals(0, countEmbeddedExceptions(metadataList));
        assertEquals("/nested-1/nested-2/nested-3/nested-4/nested-5",
                metadataList.get(1).get(RecursiveParserWrapper.EMBEDDED_RESOURCE_PATH));
    }

    /**
     * The max depth limits the nesting depth, not the number of embedded documents.
     */
    @Test(timeout = 60000)
    public void testManySiblingsAtDepthOne() throws Exception {
        NestingParser parser = new NestingParser(1, 150);
        RecursiveParserWrapper wrapper = newWrapper(parser, true);
        wrapper.parse(nestingStream(), new DefaultHandler(), new Metadata(), new ParseContext());
        assertEquals(1, parser.maxLevel);
        assertEquals(151, parser.parsed);
        List<Metadata> metadataList = wrapper.getMetadata();
        assertEquals(151, metadataList.size());
        assertEquals(0, countEmbeddedExceptions(metadataList));
    }

    /**
     * The embedded depth is restored after the max depth was reached,
     * so that it does not lower the max depth of a following parse.
     */
    @Test(timeout = 60000)
    public void testDepthRestoredAfterMaxDepthReached() throws Exception {
        NestingParser parser = new NestingParser(UNBOUNDED, 1);
        RecursiveParserWrapper wrapper = newWrapper(parser, true);
        wrapper.parse(nestingStream(), new DefaultHandler(), new Metadata(), new ParseContext());
        assertStoppedAtMaxDepth(parser, wrapper.getMetadata());

        //without reset(): a leaked depth would stop this parse before level 99
        parser.maxNesting = DEEPEST_LEVEL;
        parser.maxLevel = -1;
        wrapper.parse(nestingStream(), new DefaultHandler(), new Metadata(), new ParseContext());
        assertEquals(DEEPEST_LEVEL, parser.maxLevel);
        List<Metadata> metadataList = wrapper.getMetadata();
        assertEquals((MAX_DEPTH + 1) + (DEEPEST_LEVEL + 1), metadataList.size());
        //only the one recorded by the first parse
        assertEquals(1, countEmbeddedExceptions(metadataList));

        wrapper.reset();
        parser.maxNesting = UNBOUNDED;
        parser.maxLevel = -1;
        wrapper.parse(nestingStream(), new DefaultHandler(), new Metadata(), new ParseContext());
        assertStoppedAtMaxDepth(parser, wrapper.getMetadata());
    }

    @Test(timeout = 60000)
    public void testDepthRestoredAfterMaxDepthException() throws Exception {
        NestingParser parser = new NestingParser(UNBOUNDED, 1);
        RecursiveParserWrapper wrapper = newWrapper(parser, false);
        try {
            wrapper.parse(nestingStream(), new DefaultHandler(), new Metadata(), new ParseContext());
            fail("max embedded depth should have been reached");
        } catch (SAXException e) {
            assertMaxDepthReached(e);
        }
        assertEquals(DEEPEST_LEVEL, parser.maxLevel);

        //without reset(): a leaked depth would throw before level 99
        parser.maxNesting = DEEPEST_LEVEL;
        parser.maxLevel = -1;
        wrapper.parse(nestingStream(), new DefaultHandler(), new Metadata(), new ParseContext());
        assertEquals(DEEPEST_LEVEL, parser.maxLevel);
        List<Metadata> metadataList = wrapper.getMetadata();
        assertEquals(1 + (DEEPEST_LEVEL + 1), metadataList.size());
        assertEquals(0, countEmbeddedExceptions(metadataList));

        wrapper.reset();
        parser.maxLevel = -1;
        wrapper.parse(nestingStream(), new DefaultHandler(), new Metadata(), new ParseContext());
        assertEquals(DEEPEST_LEVEL, parser.maxLevel);
        assertEquals(DEEPEST_LEVEL + 1, wrapper.getMetadata().size());
        assertEquals(0, countEmbeddedExceptions(wrapper.getMetadata()));
    }

    private static RecursiveParserWrapper newWrapper(Parser parser, boolean catchEmbeddedExceptions) {
        return new RecursiveParserWrapper(parser,
                new BasicContentHandlerFactory(BasicContentHandlerFactory.HANDLER_TYPE.IGNORE, -1),
                catchEmbeddedExceptions);
    }

    private static InputStream nestingStream() {
        return new ByteArrayInputStream("nesting".getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Asserts that the parse of a quine stopped at the max depth: all levels
     * up to the max depth are in the metadata list and only the document at
     * the max depth records the max depth as embedded exception.
     */
    private static void assertStoppedAtMaxDepth(NestingParser parser, List<Metadata> metadataList) {
        assertEquals(DEEPEST_LEVEL, parser.maxLevel);
        //the container document plus the embedded documents at depth 1 to 100
        assertEquals(MAX_DEPTH + 1, metadataList.size());
        Metadata deepest = metadataList.get(1);
        String path = deepest.get(RecursiveParserWrapper.EMBEDDED_RESOURCE_PATH);
        assertNotNull(path);
        assertTrue(path, path.endsWith("/nested-" + DEEPEST_LEVEL + "/nested-" + MAX_DEPTH));
        String trace = deepest.get(RecursiveParserWrapper.EMBEDDED_EXCEPTION);
        assertNotNull("max depth should be recorded as embedded exception", trace);
        assertTrue(trace, trace.contains(MAX_DEPTH_MESSAGE));
        assertEquals(1, countEmbeddedExceptions(metadataList));
    }

    private static void assertMaxDepthReached(Exception e) {
        Throwable t = e;
        while (t != null) {
            if (t instanceof SAXException && MAX_DEPTH_MESSAGE.equals(t.getMessage())) {
                return;
            }
            if (t.getCause() == t) {
                break;
            }
            t = t.getCause();
        }
        throw new AssertionError("expected the max embedded depth to be reached, got: " + e);
    }

    private static int countEmbeddedExceptions(List<Metadata> metadataList) {
        int count = 0;
        for (Metadata m : metadataList) {
            if (m.get(RecursiveParserWrapper.EMBEDDED_EXCEPTION) != null) {
                count++;
            }
        }
        return count;
    }

    /**
     * Parser for a document that contains itself as embedded document,
     * up to <code>maxNesting</code> levels deep (or without end).  The
     * container document (level 0) contains <code>numEmbedded</code>
     * embedded documents, every deeper level contains one.
     */
    private static class NestingParser extends AbstractParser {

        private static final long serialVersionUID = 1L;

        private int maxNesting;
        private final int numEmbedded;
        private boolean useEmbeddedDocumentExtractor = false;
        private int level = -1;
        private int maxLevel = -1;
        private int parsed = 0;

        NestingParser(int maxNesting, int numEmbedded) {
            this.maxNesting = maxNesting;
            this.numEmbedded = numEmbedded;
        }

        public Set<MediaType> getSupportedTypes(ParseContext context) {
            return Collections.singleton(NESTING_TYPE);
        }

        public void parse(InputStream stream, ContentHandler handler,
                          Metadata metadata, ParseContext context)
                throws IOException, SAXException, TikaException {
            level++;
            try {
                parsed++;
                maxLevel = Math.max(maxLevel, level);
                XHTMLContentHandler xhtml = new XHTMLContentHandler(handler, metadata);
                xhtml.startDocument();
                xhtml.element("p", "level " + level);
                if (maxNesting == UNBOUNDED || level < maxNesting) {
                    int children = level == 0 ? numEmbedded : 1;
                    for (int i = 0; i < children; i++) {
                        Metadata embeddedMetadata = new Metadata();
                        embeddedMetadata.set(Metadata.RESOURCE_NAME_KEY, "nested-" + (level + 1));
                        if (useEmbeddedDocumentExtractor) {
                            EmbeddedDocumentExtractor extractor = context.get(
                                    EmbeddedDocumentExtractor.class,
                                    new ParsingEmbeddedDocumentExtractor(context));
                            extractor.parseEmbedded(nestingStream(), xhtml, embeddedMetadata, true);
                        } else {
                            context.get(Parser.class).parse(
                                    nestingStream(), xhtml, embeddedMetadata, context);
                        }
                    }
                }
                xhtml.endDocument();
            } finally {
                level--;
            }
        }
    }

    private static class FixedDetector implements Detector {

        private static final long serialVersionUID = 1L;

        public MediaType detect(InputStream input, Metadata metadata) throws IOException {
            return NESTING_TYPE;
        }
    }
}
