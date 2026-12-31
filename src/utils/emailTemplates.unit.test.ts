import { describe, expect, it, vi } from 'vitest';

vi.mock('../config', () => ({
    config: {
        APP_NAME: 'InChange',
        APP_URL: 'https://app.inchange.test',
        CORS_ORIGINS: 'https://app.inchange.test',
    },
}));

import {
    contactInviteSignupEmailTemplate,
    formatInviteExpirySentence,
    goalAlertEmailTemplate,
    housingTenancyAssignedEmailTemplate,
    housingTenantConnectEmailTemplate,
    housingTenantSignupEmailTemplate,
    workspaceInviteEmailTemplate,
    workspaceInviteSignupEmailTemplate,
} from './emailTemplates';

describe('emailTemplates — HTML escaping, dynamic expiry wording, and invite links', () => {
    it('escapes raw HTML in workspace invite emails and prefills ?email= on signup (Majors #2, #18)', () => {
        const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000);
        const evilWorkspace = '<a href="https://evil.example">Click Here</a>';
        const evilInviter = '<img src=x onerror=alert(1)>';
        const evilRecipient = '<b>Alice</b>';

        const existingHtml = workspaceInviteEmailTemplate(
            evilRecipient,
            evilWorkspace,
            evilInviter,
            'ADMIN<script>',
            expiresAt,
        );
        expect(existingHtml).not.toContain('<a href="https://evil.example">');
        expect(existingHtml).not.toContain('<img src=x');
        expect(existingHtml).not.toContain('<script>');
        expect(existingHtml).toContain(
            '&lt;a href=&quot;https://evil.example&quot;&gt;Click Here&lt;/a&gt;',
        );
        expect(existingHtml).toContain('&lt;b&gt;Alice&lt;/b&gt;');
        expect(existingHtml).toContain('href="https://app.inchange.test/team?tab=received"');

        const signupHtml = workspaceInviteSignupEmailTemplate(
            'new+tenant@example.com',
            evilWorkspace,
            evilInviter,
            'MEMBER',
            expiresAt,
        );
        expect(signupHtml).not.toContain('<a href="https://evil.example">');
        expect(signupHtml).toContain(
            'href="https://app.inchange.test/signup?email=new%2Btenant%40example.com"',
        );
    });

    it('computes UTC calendar-day expiry wording from expiresAt instead of hardcoding 7/14/30 days (Minor #14)', () => {
        const now = new Date('2026-12-30T22:00:00.000Z');
        const sameDay = new Date('2026-12-30T23:30:00.000Z');
        const nextDay = new Date('2026-12-31T10:00:00.000Z');
        const fiveDays = new Date('2027-01-04T09:00:00.000Z');
        const thirtyDays = new Date('2027-01-29T09:00:00.000Z');

        expect(formatInviteExpirySentence(sameDay, 7, 'This invitation', now)).toContain(
            'expires <strong>today</strong> (on <strong>Dec 30, 2026</strong>)',
        );
        expect(formatInviteExpirySentence(nextDay, 7, 'This invitation', now)).toContain(
            'expires <strong>tomorrow</strong> (on <strong>Dec 31, 2026</strong>)',
        );
        expect(formatInviteExpirySentence(fiveDays, 14, 'This request', now)).toContain(
            'expires in <strong>5 days</strong> (on <strong>Jan 4, 2027</strong>)',
        );
        expect(formatInviteExpirySentence(thirtyDays, 14, 'This invitation', now)).toContain(
            'expires in <strong>30 days</strong> (on <strong>Jan 29, 2027</strong>)',
        );

        const inThreeDays = new Date(Date.now() + 3 * 24 * 60 * 60 * 1000);
        const housingHtml = housingTenantSignupEmailTemplate({
            senderName: 'Acme Homes',
            propertyName: 'Sunset',
            unitName: 'Unit 01',
            message: null,
            signupUrl: 'https://app.inchange.test/signup?email=a%40b.test',
            expiresAt: inThreeDays,
            expiryDays: 14,
        });
        expect(housingHtml).toContain('3 days');
        expect(housingHtml).not.toContain('14 days');

        const contactHtml = contactInviteSignupEmailTemplate({
            senderName: 'Acme',
            message: null,
            signupUrl: 'https://app.inchange.test/signup',
            expiresAt: inThreeDays,
            expiryDays: 30,
        });
        expect(contactHtml).toContain('3 days');
        expect(contactHtml).not.toContain('30 days');
    });

    it('includes verify-your-account copy when needsVerification is true on housingTenantConnectEmailTemplate (Minor #11)', () => {
        const expiresAt = new Date(Date.now() + 14 * 24 * 60 * 60 * 1000);
        const unverifiedHtml = housingTenantConnectEmailTemplate({
            recipientName: 'Jane',
            senderName: 'Acme Homes',
            propertyName: 'Sunset Apartments',
            unitName: 'Unit 02',
            message: null,
            contactsUrl: 'https://app.inchange.test/settings?section=contacts',
            expiresAt,
            needsVerification: true,
        });
        expect(unverifiedHtml).toContain('verify your account email address first');
        expect(unverifiedHtml).toContain('Verify your account &amp; review');

        const verifiedHtml = housingTenantConnectEmailTemplate({
            recipientName: 'Jane',
            senderName: 'Acme Homes',
            propertyName: 'Sunset Apartments',
            unitName: 'Unit 02',
            message: null,
            contactsUrl: 'https://app.inchange.test/my-tenancies',
            expiresAt,
            needsVerification: false,
        });
        expect(verifiedHtml).not.toContain('verify your account email address first');
        expect(verifiedHtml).toContain('Review &amp; accept tenancy');
        expect(verifiedHtml).toContain('href="https://app.inchange.test/my-tenancies"');

        const assignedHtml = housingTenancyAssignedEmailTemplate({
            recipientName: 'Jane',
            senderName: 'Acme <Homes>',
            propertyName: 'Sunset & Palms',
            unitName: 'Unit 02',
            reviewUrl: 'https://app.inchange.test/rental-notices/t1',
        });
        expect(assignedHtml).toContain('Acme &lt;Homes&gt;');
        expect(assignedHtml).toContain('Sunset &amp; Palms · Unit 02');
    });

    it('escapes a goal title written by a member', () => {
        const html = goalAlertEmailTemplate({
            firstName: '<b>Alice</b>',
            title: 'Goal achieved: <script>alert(1)</script>',
            body: 'All 3 steps are done. <img src=x>',
            url: 'https://app.inchange.test/goals/1',
        });
        expect(html).not.toMatch(/<script>|<img src=x|<b>Alice/);
        expect(html).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
        expect(html).toContain('href="https://app.inchange.test/goals/1"');
    });
});
