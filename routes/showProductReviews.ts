/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import { type Review } from '@juice-shop/data/types'
import * as db from '../data/mongodb'
import * as utils from '../lib/utils'

// @ts-expect-error FIXME Type safety broken for global object
global.sleep = (time: number) => {
  if (time > 2000) {
    time = 2000
  }
  const stop = new Date().getTime()
  while (new Date().getTime() < stop + time) {
    ;
  }
}

export function showProductReviews () {
  return (req: Request, res: Response, next: NextFunction) => {
    const rawId = req.params.id
    if (!/^\d+$/.test(rawId)) {
      res.status(400).json({ error: 'Wrong Params' })
      return
    }
    const id = Number(rawId)

    const t0 = new Date().getTime()

    db.reviewsCollection.find({ product: { $in: [id, String(id)] } }).then((reviews: Review[]) => {
      const t1 = new Date().getTime()
      challengeUtils.solveIf(challenges.noSqlCommandChallenge, () => { return (t1 - t0) > 2000 })
      const user = security.authenticatedUsers.from(req)
      const sanitizedReviews = reviews.map((review: Review) => {
        const sanitized = { ...review } as Omit<Review, 'likedBy'> & { likedBy?: Review['likedBy'] }
        delete sanitized.likedBy
        if (user === undefined || review.likedBy.includes(user.data.email)) {
          sanitized.liked = true
        }
        return sanitized
      })
      res.json(utils.queryResultToJson(sanitizedReviews))
    }, () => {
      res.status(400).json({ error: 'Wrong Params' })
    })
  }
}
